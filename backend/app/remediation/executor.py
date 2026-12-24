import logging
import re
import shutil
import threading
import time
from typing import Any

import httpx

from app.config import Settings
from app.core.docker_watcher import (
    get_self_network_context,
    inspect_container_summary,
    run_multi_strategy_probe,
)
from app.core.metrics import OPSPILOT_REMEDIATIONS_TOTAL
from app.core.risk import (
    LEVEL_RANK,
    classify_alert_level,
    DECISION_AUTO,
    DECISION_ESCALATE,
    TIER_STATELESS,
    assess_remediation_decision,
    detect_restart_futile_reason,
    is_self_container,
)
from app.db.database import Database
from app.models import DiagnosisReport
from app.notify.notifier import Notifier

try:
    import docker
except ImportError:  # pragma: no cover
    docker = None  # type: ignore[assignment]

logger = logging.getLogger("opspilot.remediation")

ACTION_LABELS = {
    "restart_container": "拉起 / 优雅重启容器",
    "cleanup_docker_disk": "清理 Docker 悬空镜像与构建缓存",
    "manual_escalation": "转人工处置（零自动变更）",
}


class RemediationEngine:
    """
    纯自愈执行与失败升级引擎（无任何审批单/TTL/按钮逻辑）：
    - 可控故障在冷却、每小时熔断、维护静默与系统红线护栏内自动执行
    - 业务级真实复检（运行态 + 无二次崩溃 + 真实探活 + 启动新日志无硬错）
    - 执行失败、复检失败、熔断触发一律立即升级为 🔴 高危告警，绝不静默挂死
    - 后台自动感知人工修复恢复，核销事件并发送 ✅ 恢复闭环通知
    """

    def __init__(
        self,
        db: Database,
        cfg: Settings,
        docker_client: Any = None,
        notifier: Notifier | None = None,
        discovery: Any = None,
        watcher: Any = None,
    ):
        self.db = db
        self.cfg = cfg
        self._docker_client = docker_client
        self.notifier = notifier
        self.discovery = discovery
        self.watcher = watcher
        self._target_locks_guard = threading.Lock()
        self._target_locks: dict[str, threading.Lock] = {}
        self._reconcile_lock = threading.Lock()

    def set_notifier(self, notifier: Notifier) -> None:
        self.notifier = notifier

    def _get_docker(self):
        if self._docker_client is not None:
            return self._docker_client
        if docker is None:
            return None
        try:
            self._docker_client = docker.from_env(timeout=20)
        except Exception:
            return None
        return self._docker_client

    def _target_lock(self, key: str) -> threading.Lock:
        with self._target_locks_guard:
            return self._target_locks.setdefault(key, threading.Lock())

    def _inspect_container(self, target: str, keep_attrs: bool = True) -> dict[str, Any] | None:
        if not target:
            return None
        client = self._get_docker()
        if client is None:
            return None
        try:
            c_obj = client.containers.get(target)
            c_obj.reload()
            info = inspect_container_summary(c_obj)
            attrs = info.pop("_attrs", {})
            if self.discovery is not None:
                labels = info.get("labels") or {}
                sc = self.discovery.resolve_container_config(
                    target, labels=labels, image=info.get("image", ""), attrs=attrs
                )
                info["tier"] = sc["tier"]
                info["owner"] = sc["owner"]
                info["managed"] = sc["managed"]
            if not keep_attrs:
                info.pop("labels", None)
            else:
                info["_attrs"] = attrs
            return info
        except Exception:
            return None

    def _read_logs(self, target: str, tail: int = 60, since: int | None = None) -> str:
        client = self._get_docker()
        if client is None or not target:
            return ""
        try:
            c_obj = client.containers.get(target)
            kwargs: dict[str, Any] = {"tail": tail, "timestamps": False}
            if since is not None and since > 0:
                kwargs["since"] = int(since)
            raw = c_obj.logs(**kwargs)
            return raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
        except Exception:
            return ""

    def _get_host_disk_usage(self) -> dict[str, Any]:
        local_pct = None
        free_gb = None
        try:
            du = shutil.disk_usage("/")
            local_pct = round((du.used / du.total) * 100.0, 1) if du.total else None
            free_gb = round(du.free / (1024 ** 3), 2)
        except Exception:
            pass

        prom_pct = None
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.get(
                    f"{self.cfg.prometheus_url}/api/v1/query",
                    params={"query": '(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100'},
                )
                data = resp.json()
                series = ((data.get("data") or {}).get("result")) or []
                if data.get("status") == "success" and series:
                    prom_pct = round(float(series[0]["value"][1]), 1)
        except Exception:
            pass

        used_pct = prom_pct if prom_pct is not None else local_pct
        return {
            "used_percent": used_pct,
            "local_used_percent": local_pct,
            "free_gb": free_gb,
            "source": "node-exporter" if prom_pct is not None else "local-mount",
        }

    # --- 主入口：诊断后的二分处置 ---

    def _is_external_incident(self, inc: dict[str, Any]) -> bool:
        if inc.get("external"):
            return True
        if self.discovery is not None and hasattr(self.discovery, "is_external_service"):
            try:
                return bool(self.discovery.is_external_service(str(inc.get("service") or "")))
            except Exception:
                return False
        return False

    def handle_diagnosis(
        self, incident: dict[str, Any], report: DiagnosisReport, *, force_notify: bool = False
    ) -> dict[str, Any]:
        inc = dict(self.db.get_incident(incident["id"]) or incident)
        if inc.get("status") == "resolved":
            return {"skipped": "incident_already_resolved"}
        if self._is_external_incident(inc):
            inc["external"] = True

        target = str(inc.get("container") or report.recommended_target or inc["service"])
        cinfo = self._inspect_container(target) if target and inc.get("container") and not inc.get("external") else None
        # 容器目标在诊断完成时已不存在：静默按容器移除关闭，绝不升级假 P1
        if inc.get("container") and not inc.get("external") and inc.get("service") != "cloud-host" and cinfo is None:
            self.db.resolve_incident(
                inc["id"], operator="lifecycle-guard",
                comment="诊断处置前确认目标容器已不存在（已删除或替换），自动关闭事件且不做变更。", source="container-removed",
            )
            return {"skipped": "container_missing"}

        decision = assess_remediation_decision(
            incident=inc,
            report=report,
            container_info=cinfo,
            confidence_threshold=self.cfg.ai_confidence_threshold,
        )

        # 二次真实硬错/磁盘满复核（只查原始容器日志，避免误信任何结论文本）
        if decision.decision == DECISION_AUTO and decision.action == "restart_container":
            raw_logs = self._read_logs(decision.target, tail=60)
            futile = detect_restart_futile_reason(raw_logs)
            if futile and "磁盘空间已满" in futile:
                decision.action = "cleanup_docker_disk"
                decision.target = "docker-host"
                decision.failure_class = "host_disk"
                decision.reason = "容器日志出现磁盘写满，转入策略 B 自动清理 Docker 无用缓存。"
                report = report.model_copy(update={"failure_class": "host_disk", "recommended_action": "cleanup_docker_disk"})
            elif futile:
                decision.decision = DECISION_ESCALATE
                decision.action = "manual_escalation"
                decision.reason = f"执行前二次复核发现重启无效硬错误（{futile}），取消自动重启并告警。"
                decision.failure_class = "hard_error"
                report = report.model_copy(update={"failure_class": "hard_error", "recommended_action": "manual_escalation"})

        if decision.decision == DECISION_ESCALATE or decision.action == "manual_escalation":
            return self._escalate(
                inc_id=inc["id"],
                report=report,
                reason=decision.reason,
                kind="high_risk",
                record_action=decision.action if decision.action != "manual_escalation" else "manual_escalation",
                target=decision.target,
                force_notify=force_notify,
            )

        # 执行前故障实时性复核：若容器已自行恢复或属恢复前残留告警，安静核销而不二次重启
        if decision.action == "restart_container":
            still_active, active_note = self._verify_fault_still_active(decision.target, report)
            if not still_active:
                self.db.resolve_incident(
                    inc["id"], operator="auto-recovery-reconciler",
                    comment=active_note, source="monitor-recovery",
                )
                self.db.add_audit_log(
                    actor="system", event_type="stale_alert_skipped", incident_id=inc["id"],
                    detail=f"自愈前实时复核跳过重启：{active_note}",
                )
                return {"skipped": "recovered_before_action", "note": active_note}

        # 自动自愈前护栏检查
        now = time.time()
        guard_reason: str | None = None
        guard_kind = "high_risk"

        if not self.cfg.auto_remediate_enabled:
            guard_reason = "全局自动自愈开关已关闭（auto_remediate_enabled=false），停止自动操作并转人工。"
        elif decision.action == "restart_container":
            cool_s = self.cfg.remediation_cooldown_seconds
            recent_cool = self.db.get_recent_executions(decision.target, "restart_container", now - cool_s)
            recent_h = self.db.get_recent_executions(decision.target, "restart_container", now - 3600)
            if len(recent_h) >= self.cfg.remediation_max_per_hour:
                guard_reason = (
                    f"触发每小时熔断保护：容器 `{decision.target}` 近 1 小时已尝试自动重启 "
                    f"{len(recent_h)} 次（上限 {self.cfg.remediation_max_per_hour} 次），停止重试并升级人工介入！"
                )
                guard_kind = "circuit_breaker"
            elif recent_cool:
                last_ts = recent_cool[0].get("executed_at") or now
                remain = max(1, int(cool_s - (now - last_ts)))
                guard_reason = (
                    f"触发冷却期保护：容器 `{decision.target}` 在 {cool_s}s 内已执行过重启（剩余冷却 {remain}s），"
                    f"疑似故障未根除，停止重复重启并转人工排查。"
                )
                guard_kind = "circuit_breaker"
        elif decision.action == "cleanup_docker_disk":
            recent_clean = self.db.get_recent_executions(
                "docker-host", "cleanup_docker_disk", now - self.cfg.disk_cleanup_cooldown_seconds
            )
            if recent_clean:
                guard_reason = (
                    f"磁盘清理处于冷却期（{self.cfg.disk_cleanup_cooldown_seconds}s 内已执行过自动清理），"
                    f"说明缓存清理无法解决空间占用，直接升级人工清理业务日志/数据。"
                )
                guard_kind = "circuit_breaker"

        if guard_reason:
            return self._escalate(
                inc_id=inc["id"], report=report, reason=guard_reason, kind=guard_kind,
                record_action=decision.action, target=decision.target, force_notify=force_notify,
            )

        lock_key = f"{decision.action}:{decision.target}"
        tlock = self._target_lock(lock_key)
        if not tlock.acquire(blocking=False):
            logger.info("目标 %s 已有自愈任务正在执行，跳过重复并发执行", lock_key)
            return {"skipped": "concurrent_in_progress", "incident_id": inc["id"]}

        try:
            # 锁内再次检查维护静默（诊断耗时期间可能刚开启发版静默）
            silence = self.db.is_silenced(inc["service"], inc.get("container") or "")
            if silence is not None:
                self.db.create_remediation(
                    {
                        "incident_id": inc["id"], "action": decision.action, "target": decision.target,
                        "decision": "auto", "status": "skipped", "reason": f"维护静默窗口内（{silence['id']}）取消自动变更",
                        "operator": "ai-auto",
                    }
                )
                self.db.resolve_incident(
                    inc["id"], operator="silence-guard", comment="维护静默窗口内抑制自动干预并关闭事件", source="silenced"
                )
                return {"silenced": True, "silence_id": silence["id"]}

            if decision.action == "cleanup_docker_disk":
                return self._execute_disk_cleanup(inc, report)
            return self._execute_container_restart(inc, report, decision.target)
        finally:
            tlock.release()

    def _verify_fault_still_active(self, target: str, report: DiagnosisReport) -> tuple[bool, str]:
        """对准备执行的重启/拉起动作做实时只读复核，避免把已恢复或容器重建残留告警当成新故障再次重启。"""
        info = self._inspect_container(target, keep_attrs=True)
        if info is None:
            return False, f"实时复核发现容器 `{target}` 已不存在（可能已下线/销毁/替换），取消自动重启。"
        if not info.get("running"):
            return True, "容器当前仍处于停止状态。"
        health = str(info.get("health") or "")
        if info.get("oom_killed") or health == "unhealthy" or str(info.get("status")) == "restarting":
            return True, f"容器当前仍异常（health={health}, status={info.get('status')}）。"
        # 对崩溃/OOM/假死/5xx 类自愈候选，若实时探活已恢复健康，则判定故障已自行恢复或残留告警
        if report.failure_class in ("crash", "oom", "hang_or_5xx") or info.get("health") == "healthy":
            attrs = info.get("_attrs") or {}
            labels = info.get("labels") or {}
            probe_url_ov = ""
            if self.discovery is not None:
                probe_url_ov = self.discovery.resolve_container_config(
                    target, labels=labels, image=info.get("image", ""), attrs=attrs
                )["probe_url"]
            client = self._get_docker()
            shared_nets, host_gw = get_self_network_context(client)
            pr = run_multi_strategy_probe(
                attrs, info, shared_networks=shared_nets, host_gateway_ip=host_gw,
                probe_url=probe_url_ov, timeout=2.0,
            )
            if pr.get("ok") and report.failure_class in ("crash", "oom", "hang_or_5xx"):
                return (
                    False,
                    f"实时复核确认容器 `{target}` 当前运行正常且业务探活已通过（health={health or 'none'}），"
                    f"原故障已自行恢复或属恢复前残留告警，无需重启干预。",
                )
        return True, "实时复核确认故障仍然存在。"

    # --- 失败升级辅助 ---

    def escalate_llm_diagnosis_failure(self, inc_id: str, report: DiagnosisReport, reason: str) -> dict[str, Any]:
        """大模型未配置或诊断失败时的显式人工升级通道：绝不经分类器触发任何自动动作，直接升级告警。"""
        return self._escalate(
            inc_id=inc_id,
            report=report,
            reason=reason,
            kind="high_risk",
            record_action="manual_escalation",
            target="",
            failure_detail="未执行任何自动重启或清理变更",
            force_notify=False,
        )

    def _escalate(
        self,
        *,
        inc_id: str,
        report: DiagnosisReport,
        reason: str,
        kind: str,
        record_action: str = "manual_escalation",
        target: str = "",
        failure_detail: str = "",
        remediation_row: dict[str, Any] | None = None,
        force_notify: bool = False,
    ) -> dict[str, Any]:
        inc_before = self.db.get_incident(inc_id) or {}
        new_level = classify_alert_level(inc_before, report, kind=kind)
        prev_level = str(inc_before.get("alert_level") or "")
        prev_rank = LEVEL_RANK.get(prev_level, 0)
        new_rank = LEVEL_RANK.get(new_level, 2)
        now = time.time()

        # 在写入本轮审计前统计此前已经升级过的通知类别，用于“按类别去重”而非仅按颜色数字比较
        prior_notified_kinds: set[str] = set()
        try:
            for log_row in self.db.list_audit_logs(incident_id=inc_id, limit=100):
                et = log_row.get("event_type")
                if et not in ("self_heal_escalated", "incident_escalated"):
                    continue
                m = re.search(r"（([^）]+)）", str(log_row.get("detail") or ""))
                if m:
                    prior_notified_kinds.add(m.group(1))
                else:
                    prior_notified_kinds.add("self_heal_failed" if et == "self_heal_escalated" else "high_risk")
        except Exception:
            pass
        already_kind_notified = kind in prior_notified_kinds
        # 通知规则：等级上升必发；同等级首次出现的新通知类型（如 high_risk P1 后发生自愈失败 self_heal_failed）也必发；
        # 纯同级重复与降级通知抑制（force_notify 仅用于后端重启断点恢复等显式运维兜底场景）。
        should_notify = bool(force_notify or new_rank > prev_rank or (not already_kind_notified and new_rank >= prev_rank))

        if remediation_row is None:
            remediation_row = self.db.create_remediation(
                {
                    "incident_id": inc_id,
                    "action": record_action,
                    "target": target or inc_before.get("container") or inc_before.get("service") or "",
                    "decision": "escalate",
                    "status": "escalated",
                    "reason": reason,
                    "operator": "system",
                    "execution_output": "零自动变更：已升级人工处置" if kind == "high_risk" else reason,
                    "post_check_status": "failed" if failure_detail else "skipped",
                    "post_check_detail": failure_detail or reason,
                    "executed_at": None,
                    "finished_at": now,
                }
            )

        self.db.update_incident(
            inc_id,
            status="escalated",
            alert_level=new_level,
            escalated_at=inc_before.get("escalated_at") or now,
        )
        self.db.add_audit_log(
            actor="system",
            event_type="self_heal_escalated" if kind != "high_risk" else "incident_escalated",
            incident_id=inc_id,
            detail=f"分级处置判定 [{new_level}]（{kind}）：{reason} {failure_detail}".strip(),
        )
        OPSPILOT_REMEDIATIONS_TOTAL.labels(
            action=record_action, decision="escalate", status=kind
        ).inc()

        fresh_inc = self.db.get_incident(inc_id) or inc_before
        notified = False
        # 同级同类别重复与降级抑制；新升级类别或更高等级必定推送一次
        if self.notifier is not None and should_notify:
            if new_level == "P3":
                notified = self.notifier.send_attention_notice(fresh_inc, report, reason=reason)
            else:
                notified = self.notifier.send_high_alert(
                    fresh_inc,
                    report,
                    escalation_reason=reason,
                    failure_detail=failure_detail,
                    kind=kind if kind in ("self_heal_failed", "circuit_breaker", "high_risk") else "high_risk",
                )
        return {
            "decision": "escalate",
            "kind": kind,
            "reason": reason,
            "notified": notified,
            "remediation": remediation_row,
            "incident": fresh_inc,
        }

    # --- 磁盘策略 B：自动无害清理 -> 复检水位 -> 通过闭环 / 仍超阈值立即升级 ---

    def _execute_disk_cleanup(self, inc: dict[str, Any], report: DiagnosisReport) -> dict[str, Any]:
        client = self._get_docker()
        inc_id = inc["id"]
        before = self._get_host_disk_usage()
        now = time.time()
        rem = self.db.create_remediation(
            {
                "incident_id": inc_id,
                "action": "cleanup_docker_disk",
                "target": "docker-host",
                "decision": "auto",
                "status": "executing",
                "reason": inc.get("title", "磁盘清理"),
                "operator": "ai-auto",
                "created_at": now,
                "executed_at": now,
            }
        )
        self.db.update_incident(inc_id, status="remediating")

        if client is None:
            return self._finish_failed_remediation(
                inc, report, rem,
                exec_msg="Docker Socket 不可用，无法执行自动磁盘缓存清理。",
                post_detail="未执行清理。",
                fail_reason="磁盘告警自动清理失败（Docker 不可用），立即升级人工处理。",
            )

        reclaimed_bytes = 0
        details: list[str] = []
        try:
            img_res = client.images.prune(filters={"dangling": True}) or {}
            mb = round(int(img_res.get("SpaceReclaimed") or 0) / (1024 * 1024), 1)
            reclaimed_bytes += int(img_res.get("SpaceReclaimed") or 0)
            details.append(f"悬空镜像释放 {mb} MB")
        except Exception as exc:
            details.append(f"悬空镜像清理异常: {exc}")

        try:
            api_obj = getattr(client, "api", None)
            if api_obj is not None and hasattr(api_obj, "prune_builds"):
                bld_res = api_obj.prune_builds() or {}
                mb_b = round(int(bld_res.get("SpaceReclaimed") or 0) / (1024 * 1024), 1)
                reclaimed_bytes += int(bld_res.get("SpaceReclaimed") or 0)
                details.append(f"构建缓存释放 {mb_b} MB")
        except Exception as exc:
            details.append(f"构建缓存清理异常: {exc}")

        settle = min(2.0, max(0.0, float(self.cfg.post_check_delay_seconds) / 5.0))
        if settle > 0:
            time.sleep(settle)
        after = self._get_host_disk_usage()

        total_mb = round(reclaimed_bytes / (1024 * 1024), 1)
        exec_msg = f"已安全清理 Docker 悬空镜像与构建缓存，共释放 {total_mb} MB（{'；'.join(details)}）。未触碰任何容器、数据卷或有标签业务镜像。"
        before_pct = before.get("used_percent")
        after_pct = after.get("used_percent")
        threshold = self.cfg.disk_usage_threshold_percent
        post_ok = after_pct is not None and after_pct < threshold
        post_detail = (
            f"清理前根分区使用率 {before_pct if before_pct is not None else '?'}% -> 清理后 {after_pct if after_pct is not None else '?'}%"
            f"（告警阈值 {threshold}%，数据源 {after.get('source')}）。"
            + ("水位已回落至安全线以下。" if post_ok else "清理后仍高于安全阈值，业务日志/数据占用需人工介入。")
        )

        updated_rem = self.db.update_remediation(
            rem["id"],
            status="succeeded" if post_ok else "failed",
            execution_output=exec_msg,
            post_check_status="passed" if post_ok else "failed",
            post_check_detail=post_detail,
            finished_at=time.time(),
        )
        self.db.add_audit_log(
            actor="ai-auto", event_type="disk_cleanup_executed", incident_id=inc_id,
            detail=f"{exec_msg} {post_detail}",  # type: ignore[union-attr]
        )
        OPSPILOT_REMEDIATIONS_TOTAL.labels(
            action="cleanup_docker_disk", decision="auto", status="succeeded" if post_ok else "failed"
        ).inc()

        if post_ok:
            updated_inc, _, just_closed = self.db.resolve_incident(
                inc_id, operator="ai-auto", comment=post_detail, source="ai-auto"
            )
            if self.notifier is not None and updated_inc and just_closed:
                self.notifier.send_auto_heal_report(updated_inc, report, updated_rem or rem)
            return {"decision": "auto", "status": "succeeded", "incident": updated_inc, "remediation": updated_rem}

        return self._escalate(
            inc_id=inc_id,
            report=report,
            reason="AI 已自动执行无害磁盘缓存清理，但清理后磁盘使用率仍超阈值，自动处置无效，需人工清理业务文件/日志。",
            kind="self_heal_failed",
            failure_detail=post_detail,
            remediation_row=updated_rem,
        )

    # --- 容器重启 / 拉起 + 业务级真实复检 ---

    def _execute_container_restart(
        self, inc: dict[str, Any], report: DiagnosisReport, target: str
    ) -> dict[str, Any]:
        inc_id = inc["id"]
        # 执行瞬间再次核验红线与 tier（防标签刚变更）
        pre_info = self._inspect_container(target, keep_attrs=True)
        if pre_info is None:
            return self._fail_restart_with_escalation(
                inc, report, target, "执行前无法获取容器实时状态（容器不存在或 Docker 异常）。"
            )
        labels = pre_info.get("labels") or {}
        if (
            is_self_container(target, container_id=str(pre_info.get("container_id") or ""), labels=labels)
            or pre_info.get("tier") != TIER_STATELESS
            or pre_info.get("managed") is False
        ):
            return self._escalate(
                inc_id=inc_id, report=report,
                reason=f"执行前安全复核拦截：`{target}` 当前分级为 {pre_info.get('tier')} 或属系统保护对象，取消自动变更。",
                kind="high_risk", record_action="restart_container", target=target,
            )

        now = time.time()
        rem = self.db.create_remediation(
            {
                "incident_id": inc_id,
                "action": "restart_container",
                "target": target,
                "decision": "auto",
                "status": "executing",
                "reason": report.action_reason,
                "operator": "ai-auto",
                "created_at": now,
                "executed_at": now,  # 记录真实尝试时间，失败也计入每小时熔断配额
            }
        )
        self.db.update_incident(inc_id, status="remediating")

        pre_rc = int(pre_info.get("restart_count") or 0)
        restart_ts = time.time()
        client = self._get_docker()
        if client is None:
            return self._fail_restart_with_escalation(inc, report, target, "Docker Socket 不可用。", rem)

        if self.watcher is not None and hasattr(self.watcher, "mark_self_operation"):
            self.watcher.mark_self_operation(target, duration=120.0)
        try:
            try:
                c_obj = client.containers.get(target)
                c_obj.reload()
                running_before = pre_info.get("running")
                if running_before and str(c_obj.status) == "running":
                    c_obj.restart(timeout=10)
                    exec_msg = f"已通过 Docker API 对运行中容器 `{target}` 执行优雅重启（timeout=10s）。"
                else:
                    c_obj.start()
                    exec_msg = f"已拉起原状态为 `{pre_info.get('status')}` 的无状态容器 `{target}`（docker start）。"
            except Exception as exc:
                return self._fail_restart_with_escalation(inc, report, target, f"调用 Docker 重启/拉起接口失败: {exc}", rem)

            delay = max(0, min(float(self.cfg.post_check_delay_seconds), 30.0))
            if delay > 0:
                time.sleep(delay)

            post_ok, post_detail = self._post_check_container(
                target, pre_restart_count=pre_rc, restart_started_ts=restart_ts
            )
        finally:
            if self.watcher is not None and hasattr(self.watcher, "clear_self_operation"):
                self.watcher.clear_self_operation(target)
        updated_rem = self.db.update_remediation(
            rem["id"],
            status="succeeded" if post_ok else "failed",
            execution_output=exec_msg,
            post_check_status="passed" if post_ok else "failed",
            post_check_detail=post_detail,
            finished_at=time.time(),
        )
        self.db.add_audit_log(
            actor="ai-auto", event_type="remediation_executed", incident_id=inc_id,
            detail=f"{exec_msg} | 复检：{post_detail}",
        )
        OPSPILOT_REMEDIATIONS_TOTAL.labels(
            action="restart_container", decision="auto", status="succeeded" if post_ok else "failed"
        ).inc()

        if post_ok:
            updated_inc, _, just_closed = self.db.resolve_incident(
                inc_id, operator="ai-auto", comment=post_detail, source="ai-auto"
            )
            if self.notifier is not None and updated_inc and just_closed:
                self.notifier.send_auto_heal_report(updated_inc, report, updated_rem or rem)
            return {"decision": "auto", "status": "succeeded", "incident": updated_inc, "remediation": updated_rem}

        return self._escalate(
            inc_id=inc_id, report=report,
            reason="AI 自动执行重启/拉起后，业务级真实复检未通过（假恢复或启动即崩），立即停止自动重试并升级人工介入。",
            kind="self_heal_failed", failure_detail=post_detail, remediation_row=updated_rem,
        )

    def _fail_restart_with_escalation(
        self, inc: dict[str, Any], report: DiagnosisReport, target: str,
        err_msg: str, rem: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if rem is None:
            rem = self.db.create_remediation(
                {
                    "incident_id": inc["id"], "action": "restart_container", "target": target,
                    "decision": "auto", "status": "executing", "reason": report.action_reason,
                    "operator": "ai-auto", "executed_at": time.time(),
                }
            )
        updated_rem = self.db.update_remediation(
            rem["id"], status="failed", execution_output=err_msg,
            post_check_status="failed", post_check_detail="未通过执行阶段，未进入复检。",
            finished_at=time.time(),
        )
        OPSPILOT_REMEDIATIONS_TOTAL.labels(
            action="restart_container", decision="auto", status="failed"
        ).inc()
        return self._escalate(
            inc_id=inc["id"], report=report,
            reason="AI 自动修复指令执行失败，容器可能仍处于故障状态，立即升级人工处理。",
            kind="self_heal_failed", failure_detail=err_msg, remediation_row=updated_rem,
        )

    def _post_check_container(
        self, target: str, *, pre_restart_count: int, restart_started_ts: float
    ) -> tuple[bool, str]:
        max_attempts = max(1, int(self.cfg.post_check_retries) + 1)
        last_detail = ""

        for attempt in range(max_attempts):
            info = self._inspect_container(target, keep_attrs=True)
            if info is None:
                last_detail = f"复检无法获取容器 `{target}` 状态。"
            else:
                attrs = info.get("_attrs") or {}
                running = bool(info.get("running"))
                oom = bool(info.get("oom_killed"))
                health = str(info.get("health") or "")
                status_str = str(info.get("status") or "")
                cur_rc = int(info.get("restart_count") or 0)

                # 致命状态直接判失败，不再等待重试
                if oom or status_str in ("exited", "dead"):
                    last_detail = f"复检失败：重启后容器再次退出（status={status_str}, oom_killed={oom}, exit_code={info.get('exit_code')}）。"
                    return False, last_detail

                # 新启动日志硬错扫描（绝不把“无 SyntaxError”类自然语言当报错，仅查原始日志正则）
                new_logs = self._read_logs(target, tail=60, since=int(restart_started_ts) if restart_started_ts else None)
                futile = detect_restart_futile_reason(new_logs)
                if futile:
                    return False, f"复检失败（假恢复拦截）：重启后新增日志出现「{futile}」，典型日志：{new_logs.strip().splitlines()[-1][:160] if new_logs.strip() else ''}"

                if cur_rc > pre_restart_count + 1:
                    return False, f"复检失败：重启后持续二次崩溃（RestartCount {pre_restart_count} -> {cur_rc}）。"

                client = self._get_docker()
                shared_nets, host_gw = get_self_network_context(client)
                labels = info.get("labels") or {}
                probe_url_ov = ""
                probe_port_ov = 0
                if self.discovery is not None:
                    scfg = self.discovery.resolve_container_config(
                        target, labels=labels, image=info.get("image", ""), attrs=attrs
                    )
                    probe_url_ov = scfg["probe_url"]
                    probe_port_ov = int(scfg.get("probe_port") or 0)

                pr = run_multi_strategy_probe(
                    attrs, info,
                    shared_networks=shared_nets, host_gateway_ip=host_gw,
                    probe_url=probe_url_ov, probe_port=probe_port_ov, timeout=2.5,
                )
                probe_ok = bool(pr.get("ok"))
                # 若原生 Healthcheck 处于 starting 中但 HTTP/TCP 端口已就绪，采用业务端口结果为准
                if health == "starting" and pr.get("strategy") == "healthcheck":
                    probe_ok = True

                port_desc = ""
                if pr.get("strategy") == "probe_url":
                    p = pr.get("primary") or {}
                    port_desc = f"probe_url 探活 {'通过' if probe_ok else '失败'}（{p.get('target', '')}，HTTP={p.get('status_code') or '-'}，{p.get('latency_ms', '-')}ms）"
                elif pr.get("strategy") == "port_probe":
                    res_list = pr.get("results") or []
                    port_desc = f"端口/HTTP 探活 {'全部通过' if probe_ok else '存在失败项'}（共探测 {len(res_list)} 个端点）"
                    if not probe_ok:
                        bad = next((r for r in res_list if not r.get("ok")), {})
                        port_desc += f"：{bad.get('error', '')}"

                running_ok = running and health != "unhealthy" and status_str == "running"
                if running_ok and probe_ok and health != "starting":
                    return True, f"复检通过：容器 `{target}` running=true、未二次崩溃、{port_desc}、启动新日志无硬错。"
                if running_ok and probe_ok and health == "starting" and attempt >= 1:
                    return True, f"复检通过：容器 `{target}` running=true 且业务端口已连通（Healthcheck 仍在启动宽限期），启动日志无硬错。"
                last_detail = (
                    f"第 {attempt + 1} 次复检未完全就绪：running={running}, health={health or 'none'}, "
                    f"status={status_str}，{port_desc or '端口探测未通过'}。"
                )

            if attempt < max_attempts - 1:
                time.sleep(3.0)

        return False, last_detail

    # --- 断点恢复与人工修复自动核销 ---

    def recover_interrupted_remediations(self) -> int:
        """服务重启后，对中断在 executing 的自愈记录立即做只读复检，明确闭环或升级告警。"""
        count = 0
        for rem in self.db.list_interrupted_remediations():
            inc = self.db.get_incident(rem.get("incident_id") or "")
            if not inc or inc.get("status") == "resolved":
                self.db.update_remediation(rem["id"], status="failed", post_check_status="skipped", finished_at=time.time())
                continue
            if rem["action"] == "restart_container" and rem.get("target"):
                ok, detail = self._post_check_container(
                    rem["target"], pre_restart_count=0, restart_started_ts=float(rem.get("executed_at") or rem["created_at"])
                )
            elif rem["action"] == "cleanup_docker_disk":
                disk = self._get_host_disk_usage()
                ok = disk.get("used_percent") is not None and disk["used_percent"] < self.cfg.disk_usage_threshold_percent
                detail = f"断点恢复磁盘复检：当前使用率 {disk.get('used_percent')}%（阈值 {self.cfg.disk_usage_threshold_percent}%）。"
            else:
                ok, detail = False, "断点记录类型无法复检。"

            updated_rem = self.db.update_remediation(
                rem["id"], status="succeeded" if ok else "failed",
                post_check_status="passed" if ok else "failed", post_check_detail=detail,
                finished_at=time.time(),
            )
            count += 1
            if ok:
                updated_inc, _, just_closed = self.db.resolve_incident(
                    inc["id"], operator="ai-auto-recovery", comment=f"重启断点核验通过：{detail}", source="ai-auto"
                )
                if self.notifier and updated_inc and just_closed:
                    rep = DiagnosisReport.model_validate(inc["diagnosis"]) if inc.get("diagnosis") else DiagnosisReport(
                        summary=inc["title"], root_cause="断点恢复核验通过", impact=inc["title"]
                    )
                    self.notifier.send_auto_heal_report(updated_inc, rep, updated_rem or rem)
            else:
                rep = DiagnosisReport.model_validate(inc["diagnosis"]) if inc.get("diagnosis") else DiagnosisReport(
                    summary=inc["title"], root_cause="服务重启后断点恢复复检未通过", impact="故障未闭环", manual_steps=[f"docker logs --tail 100 {rem['target']}"]
                )
                self._escalate(
                    inc_id=inc["id"], report=rep,
                    reason="OpsPilot 重启恢复期间发现此前自愈任务未闭环，断点复检确认服务仍未恢复，立即升级人工介入。",
                    kind="self_heal_failed", failure_detail=detail, remediation_row=updated_rem, force_notify=True,
                )
        return count

    def reconcile_deleted_containers(self, min_quiet_seconds: float = 20.0) -> list[str]:
        """清理因容器被删除/销毁而永远不可能自愈或恢复探测的孤儿事件（静默关单，不推送骚扰恢复卡）。"""
        closed: list[str] = []
        try:
            items = self.db.list_incidents(active_only=True, limit=500)
            now = time.time()
            for inc in items:
                container = str(inc.get("container") or "").strip()
                if not container or inc.get("service") == "cloud-host" or self._is_external_incident(inc):
                    continue
                last_activity = float(inc.get("last_alert_at") or inc.get("created_at") or now)
                if now - last_activity < float(min_quiet_seconds):
                    continue
                if self._inspect_container(container) is not None:
                    continue
                _, _, just_closed = self.db.resolve_incident(
                    inc["id"], operator="lifecycle-guard",
                    comment="目标容器已不存在且超过静默宽限期，自动关闭孤儿事件。", source="container-removed",
                )
                if just_closed:
                    closed.append(inc["id"])
        except Exception as exc:
            logger.warning("孤儿事件清理异常: %s", exc)
        return closed

    def reconcile_manual_recovery(self) -> list[str]:
        """自动感知人工修复（docker start/restart、修配置、清磁盘）生效后核销 Incident 并推送 ✅ 恢复闭环通知。"""
        if not self._reconcile_lock.acquire(blocking=False):
            return []
        resolved_ids: list[str] = []
        try:
            now = time.time()
            for inc in self.db.list_escalated_incidents():
                anchor_ts = float(inc.get("escalated_at") or inc.get("updated_at") or inc["created_at"])
                if now - anchor_ts < 20.0:
                    continue  # 留足人工操作后的启动宽限，防短暂窗口误判
                service = inc["service"]
                if self.db.is_silenced(service, inc.get("container") or ""):
                    continue

                recovered = False
                detail = ""
                if inc.get("category") == "disk" or "HostRootDiskLow" in (inc.get("alert_names") or []):
                    disk = self._get_host_disk_usage()
                    used = disk.get("used_percent")
                    if used is not None and used < self.cfg.disk_usage_threshold_percent:
                        recovered = True
                        detail = f"宿主机根分区使用率已回落至 {used}%（低于 {self.cfg.disk_usage_threshold_percent}% 阈值）。"
                else:
                    target = str(inc.get("container") or "")
                    if not target or service == "cloud-host":
                        continue
                    info = self._inspect_container(target, keep_attrs=True)
                    if not info or not info.get("running") or info.get("oom_killed"):
                        continue
                    if str(info.get("health") or "") in ("unhealthy", "starting"):
                        continue
                    attrs = info.get("_attrs") or {}
                    client = self._get_docker()
                    shared_nets, host_gw = get_self_network_context(client)
                    try:
                        scfg = self.discovery.resolve_container_config(
                            target, labels=info.get("labels") or {}, image=info.get("image", ""), attrs=attrs
                        ) if self.discovery is not None else {}
                        pr = run_multi_strategy_probe(
                            attrs, info, shared_networks=shared_nets, host_gateway_ip=host_gw,
                            probe_url=scfg.get("probe_url") or "",
                            probe_port=int(scfg.get("probe_port") or 0),
                            timeout=2.0,
                        )
                        if pr.get("ok"):
                            recovered = True
                            detail = f"巡检确认容器 `{target}` 已恢复运行（status={info.get('status')}, health={info.get('health') or 'none'}），主动探活通过。"
                    except Exception:
                        continue

                if recovered:
                    updated_inc, mttr, just_closed = self.db.resolve_incident(
                        inc["id"], operator="auto-recovery-reconciler",
                        comment=detail, source="manual-recovery",
                    )
                    if updated_inc and just_closed:
                        resolved_ids.append(inc["id"])
                        if self.notifier is not None:
                            self.notifier.send_recovery_notice(
                                updated_inc,
                                reason=detail,
                                recovery_source="人工处置后自动感知核销",
                            )
        except Exception as exc:
            logger.warning("自动恢复核销巡检异常: %s", exc)
        finally:
            self._reconcile_lock.release()
        return resolved_ids
