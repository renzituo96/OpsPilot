import logging
import re
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from app.config import Settings
from app.core.metrics import OPSPILOT_REMEDIATIONS_TOTAL
from app.db.database import Database
from app.models import DiagnosisReport

try:
    import docker
except ImportError:  # pragma: no cover
    docker = None  # type: ignore[assignment]

logger = logging.getLogger("opspilot.remediation")


def _parse_docker_timestamp(iso_str: str | None) -> float:
    """兼容 Docker 纳秒精度 ISO8601 时间戳（如 2026-12-17T10:06:02.478788833Z）。"""
    if not iso_str or iso_str.startswith("0001-01-01"):
        return 0.0
    s = iso_str.strip().replace("Z", "+00:00")
    match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", s)
    if match:
        base, frac, tz = match.groups()
        if frac:
            s = f"{base}.{frac[:6].ljust(6, '0')}{tz}"
        else:
            s = f"{base}{tz}"
    try:
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0

# 严格预定义的安全动作白名单元数据（绝不允许执行任意 Shell 字符串）
ACTION_METADATA: dict[str, dict[str, str]] = {
    "clean_temp_logs": {
        "default_risk": "L1",
        "label": "清理业务隔离临时日志目录",
        "preview_tpl": "安全删除隔离目录 {target} 下的 *.log / *.tmp 临时归档文件",
    },
    "reset_demo_chaos": {
        "default_risk": "L1",
        "label": "重置演示业务内部异常注入态",
        "preview_tpl": "POST {demo_url}/internal/chaos/reset（释放演练态 CPU/内存/5xx）",
    },
    "restart_container": {
        "default_risk": "L2",
        "label": "优雅重启托管白名单容器",
        "preview_tpl": "docker restart {target}（受白名单、冷却时间与每小时熔断次数保护）",
    },
    "manual_escalation": {
        "default_risk": "L2",
        "label": "转交值班 SRE 人工介入处理",
        "preview_tpl": "高风险或宿主机层面故障，不执行自动变更，转交人工按 SOP 处理",
    },
}


class RemediationEngine:
    """
    三级权限安全自愈引擎（Human-in-the-Loop）：
    - L0 只读诊断：由 Agent 自动完成
    - L1 低风险可逆动作：白名单保护 + 冷却熔断，可配置开启自动自愈或走人工确认
    - L2 高风险变更：严格要求人工审批后按白名单执行，或转人工手动处理
    """

    def __init__(self, db: Database, cfg: Settings):
        self.db = db
        self.cfg = cfg
        self._docker_client = None
        self._reconcile_lock = threading.Lock()

    def _get_docker(self):
        if docker is None:
            return None
        if self._docker_client is None:
            try:
                self._docker_client = docker.from_env()
            except Exception:
                return None
        return self._docker_client

    def create_proposal_from_diagnosis(
        self, incident: dict[str, Any], report: DiagnosisReport
    ) -> dict[str, Any]:
        action = report.recommended_action
        if action not in ACTION_METADATA:
            action = "manual_escalation"

        meta = ACTION_METADATA[action]
        risk_level = meta["default_risk"]
        target = report.recommended_target or incident.get("container") or incident["service"]
        if action == "clean_temp_logs":
            target = str(self.cfg.chaos_disk_dir)

        preview = meta["preview_tpl"].format(
            target=target,
            demo_url=self.cfg.demo_service_url,
        )

        rem_id = f"REM-{time.strftime('%m%d%H%M')}-{uuid.uuid4().hex[:4].upper()}"
        baseline_disk_mb = self._get_chaos_disk_mb() if action == "clean_temp_logs" else None
        proposal = self.db.create_remediation(
            {
                "id": rem_id,
                "incident_id": incident["id"],
                "action": action,
                "target": target,
                "risk_level": risk_level,
                "reason": report.action_reason or report.summary,
                "command_preview": preview,
                "status": "pending_approval",
                "baseline_disk_mb": baseline_disk_mb,
                "created_at": time.time(),
            }
        )
        self.db.add_audit_log(
            actor="ai-agent",
            event_type="remediation_proposed",
            incident_id=incident["id"],
            detail=f"生成修复提案 {rem_id}：动作={action}，目标={target}，风险等级={risk_level}",
        )

        # 判断是否满足 AI 自动自愈策略（宿主机/有状态 manual_escalation 永不自动执行；
        # 容器重启额外强校验 target 必须在 MANAGED_CONTAINERS 托管白名单内，且执行时受冷却与熔断保护）
        should_auto = (
            action != "manual_escalation"
            and self.cfg.auto_remediate_l1
            and action in self.cfg.l1_auto_actions
            and (action != "restart_container" or target in self.cfg.managed_containers)
        )
        if should_auto:
            logger.info("AI 自动自愈策略命中，自动执行白名单提案 %s (%s -> %s)", rem_id, action, target)
            return self.approve_and_execute(
                proposal_id=rem_id,
                operator="auto-l1-policy",
                comment="命中白名单 AI 自动自愈策略（受白名单/冷却/熔断护栏保护）",
                is_auto=True,
            )

        self.db.update_incident(incident["id"], status="awaiting_approval")
        return proposal

    def _check_guardrails(self, action: str, target: str) -> str | None:
        """
        安全护栏校验：
        1. 容器白名单校验（重启容器仅允许操作 MANAGED_CONTAINERS 列表内的容器）
        2. 冷却期校验（防止短时间重复重启）
        3. 每小时熔断上限校验（防止死循环雪崩）
        """
        if action not in ACTION_METADATA:
            return f"动作 `{action}` 不在安全白名单内，已拒绝执行。"

        if action == "restart_container" and target not in self.cfg.managed_containers:
            return (
                f"容器 `{target}` 不在托管白名单 {self.cfg.managed_containers} 内，安全护栏已拦截！"
            )

        now = time.time()
        cooldown_since = now - self.cfg.remediation_cooldown_seconds
        recent_cool = self.db.get_recent_executions(target, action, cooldown_since)
        if recent_cool:
            last_ts = recent_cool[0].get("executed_at") or now
            remain = max(1, int(self.cfg.remediation_cooldown_seconds - (now - last_ts)))
            return (
                f"触发冷却期保护：目标 `{target}` 在 {self.cfg.remediation_cooldown_seconds}s 内已执行过 `{action}`，"
                f"需等待约 {remain}s 后才允许再次执行。"
            )

        hour_since = now - 3600
        recent_hour = self.db.get_recent_executions(target, action, hour_since)
        if len(recent_hour) >= self.cfg.remediation_max_per_hour:
            return (
                f"触发每小时熔断保护：目标 `{target}` 近 1 小时已执行 `{action}` "
                f"{len(recent_hour)} 次（上限 {self.cfg.remediation_max_per_hour} 次），已强制转人工排查！"
            )

        return None

    def approve_and_execute(
        self,
        proposal_id: str,
        operator: str = "sre-oncall",
        comment: str = "",
        is_auto: bool = False,
        expected_action: str | None = None,
    ) -> dict[str, Any]:
        proposal = self.db.get_remediation(proposal_id)
        if not proposal:
            raise ValueError(f"未找到修复提案: {proposal_id}")
        if proposal["status"] not in ("pending_approval", "blocked_guardrail"):
            raise ValueError(f"提案当前状态为 {proposal['status']}，不可重复执行")

        action = proposal["action"]
        if expected_action and expected_action != action:
            raise ValueError(
                f"防呆校验失败：提案 {proposal_id} 对应动作为 `{action}`，与你输入的 `{expected_action}` 不一致，已拒绝执行！"
            )
        target = proposal["target"]
        inc_id = proposal["incident_id"]
        risk_level = proposal["risk_level"]

        if action == "manual_escalation":
            updated = self.db.update_remediation(
                proposal_id,
                status="succeeded",
                approved_by=operator,
                executed_at=time.time(),
                execution_output="已确认转交值班 SRE 人工介入处理（系统未执行自动变更）。",
                post_check_status="skipped",
                post_check_detail="人工处置流程，请处理完成后手动关闭事件。",
            )
            self.db.add_audit_log(
                actor=operator,
                event_type="remediation_approved",
                incident_id=inc_id,
                detail=f"确认人工升级工单 {proposal_id}。备注：{comment or '无'}",
            )
            OPSPILOT_REMEDIATIONS_TOTAL.labels(
                action=action, risk_level=risk_level, status="manual_ack"
            ).inc()
            return updated  # type: ignore[return-value]

        # 护栏校验
        guard_err = self._check_guardrails(action, target)
        if guard_err:
            updated = self.db.update_remediation(
                proposal_id,
                status="blocked_guardrail",
                approved_by=operator,
                execution_output=guard_err,
            )
            self.db.update_incident(inc_id, status="awaiting_approval")
            self.db.add_audit_log(
                actor="system",
                event_type="remediation_blocked",
                incident_id=inc_id,
                detail=f"安全护栏拦截提案 {proposal_id}：{guard_err}",
            )
            OPSPILOT_REMEDIATIONS_TOTAL.labels(
                action=action, risk_level=risk_level, status="blocked"
            ).inc()
            return updated  # type: ignore[return-value]

        # 先将提案置为 executing 锁定状态，避免 5 秒后台巡检器在复检等待期间并发抢先核销
        self.db.update_remediation(proposal_id, status="executing", approved_by=operator)
        self.db.update_incident(inc_id, status="remediating")
        self.db.add_audit_log(
            actor=operator,
            event_type="remediation_approved",
            incident_id=inc_id,
            detail=f"{'自动' if is_auto else '人工'}批准执行提案 {proposal_id}（{action} -> {target}）。备注：{comment or '无'}",
        )

        # 执行白名单安全动作
        ok, output = self._run_whitelisted_action(action, target)
        exec_ts = time.time()

        if not ok:
            updated = self.db.update_remediation(
                proposal_id,
                status="failed",
                approved_by=operator,
                executed_at=exec_ts,
                execution_output=output,
                post_check_status="failed",
                post_check_detail="修复动作执行失败，跳过恢复复检。",
            )
            self.db.update_incident(inc_id, status="awaiting_approval")
            self.db.add_audit_log(
                actor=operator,
                event_type="remediation_executed",
                incident_id=inc_id,
                detail=f"提案 {proposal_id} 执行失败：{output}",
            )
            OPSPILOT_REMEDIATIONS_TOTAL.labels(
                action=action, risk_level=risk_level, status="failed"
            ).inc()
            return updated  # type: ignore[return-value]

        # 执行恢复复检（Post-Check）
        post_ok, post_detail = self._post_check(action, target=target)
        updated = self.db.update_remediation(
            proposal_id,
            status="succeeded",
            approved_by=operator,
            executed_at=exec_ts,
            execution_output=output,
            post_check_status="passed" if post_ok else "failed",
            post_check_detail=post_detail,
        )
        self.db.add_audit_log(
            actor=operator,
            event_type="remediation_executed",
            incident_id=inc_id,
            detail=f"提案 {proposal_id} 执行成功：{output} | 复检结果：{post_detail}",
        )
        OPSPILOT_REMEDIATIONS_TOTAL.labels(
            action=action, risk_level=risk_level, status="succeeded"
        ).inc()

        # 复检通过则自动闭环并计算 MTTR
        if post_ok:
            inc = self.db.get_incident(inc_id)
            if inc and inc["status"] != "resolved":
                now = time.time()
                mttr = round(max(1.0, now - inc["created_at"]), 1)
                self.db.update_incident(
                    inc_id,
                    status="resolved",
                    resolved_at=now,
                    mttr_seconds=mttr,
                    updated_at=now,
                )
                self.db.add_audit_log(
                    actor="system",
                    event_type="incident_resolved",
                    incident_id=inc_id,
                    detail=f"自愈复检通过，故障事件 {inc_id} 已自动闭环，实测 MTTR = {mttr}s",
                )
        else:
            self.db.update_incident(inc_id, status="awaiting_approval")

        return updated  # type: ignore[return-value]

    def reject_proposal(
        self, proposal_id: str, operator: str = "sre-oncall", comment: str = ""
    ) -> dict[str, Any]:
        proposal = self.db.get_remediation(proposal_id)
        if not proposal:
            raise ValueError(f"未找到修复提案: {proposal_id}")
        updated = self.db.update_remediation(
            proposal_id,
            status="rejected",
            approved_by=operator,
            execution_output=f"已由 {operator} 驳回。原因：{comment or '经评估暂不执行自动变更'}",
        )
        self.db.add_audit_log(
            actor=operator,
            event_type="remediation_rejected",
            incident_id=proposal["incident_id"],
            detail=f"驳回修复提案 {proposal_id}。原因：{comment or '无'}",
        )
        OPSPILOT_REMEDIATIONS_TOTAL.labels(
            action=proposal["action"], risk_level=proposal["risk_level"], status="rejected"
        ).inc()
        return updated  # type: ignore[return-value]

    def _run_whitelisted_action(self, action: str, target: str) -> tuple[bool, str]:
        if action == "clean_temp_logs":
            base_dir = Path(self.cfg.chaos_disk_dir).resolve()
            if not base_dir.exists():
                return True, f"目录 {base_dir} 不存在，无需清理（释放 0.0 MB）。"
            removed_files: list[str] = []
            freed_bytes = 0
            for item in list(base_dir.rglob("*")):
                resolved = item.resolve()
                # 严防路径穿越：必须在隔离目录边界内部且仅清理 .log / .tmp
                if not str(resolved).startswith(str(base_dir)):
                    continue
                if resolved.is_file() and resolved.suffix.lower() in (".log", ".tmp"):
                    try:
                        sz = resolved.stat().st_size
                        resolved.unlink()
                        removed_files.append(resolved.name)
                        freed_bytes += sz
                    except OSError as exc:
                        logger.warning("删除临时日志失败 %s: %s", resolved, exc)
            freed_mb = round(freed_bytes / (1024 * 1024), 2)
            return (
                True,
                f"已安全清理 {len(removed_files)} 个临时日志文件（{', '.join(removed_files[:5]) or '无'}），共释放磁盘 {freed_mb} MB。",
            )

        if action == "reset_demo_chaos":
            url = f"{self.cfg.demo_service_url}/internal/chaos/reset"
            try:
                with httpx.Client(timeout=8.0) as client:
                    resp = client.post(url)
                    resp.raise_for_status()
                return True, f"已调用 {url} 清空演示服务故障注入态，返回 HTTP {resp.status_code}。"
            except Exception as exc:
                return False, f"调用 {url} 失败: {exc}"

        if action == "restart_container":
            client = self._get_docker()
            if client is None:
                return False, "Docker Socket 不可用，无法在当前环境执行容器重启。"
            try:
                container = client.containers.get(target)
                container.reload()
                if container.status == "running":
                    container.restart(timeout=10)
                    return True, f"已通过 Docker API 优雅重启白名单容器 `{target}`。"
                else:
                    container.start()
                    return True, f"检测到容器 `{target}` 原状态为 {container.status}，已执行拉起启动。"
            except Exception as exc:
                return False, f"重启容器 `{target}` 失败: {exc}"

        return False, f"不支持的动作类型: {action}"

    def _get_chaos_disk_mb(self) -> float:
        base_dir = Path(self.cfg.chaos_disk_dir)
        total_bytes = 0
        if base_dir.exists():
            for item in base_dir.rglob("*"):
                if item.is_file():
                    try:
                        total_bytes += item.stat().st_size
                    except OSError:
                        pass
        return round(total_bytes / (1024 * 1024), 2)

    def _post_check(
        self, action: str, target: str = "", skip_delay: bool = False
    ) -> tuple[bool, str]:
        if action == "clean_temp_logs":
            total_mb = self._get_chaos_disk_mb()
            if total_mb < 10.0:
                return True, f"复检通过：隔离日志目录当前占用仅 {total_mb} MB（< 10MB 安全线）。"
            return False, f"复检未通过：隔离目录仍占用 {total_mb} MB，请人工检查非 .log/.tmp 大文件。"

        # 容器重启或故障重置后等待服务就绪
        if not skip_delay:
            delay = max(0, min(self.cfg.post_check_delay_seconds, 12))
            if delay > 0:
                time.sleep(delay)

        # 通用零侵入复检：对于任意自定义业务容器（非内置 demo-service），直接通过 Docker API 核验运行态与健康状态
        if action == "restart_container" and target and target != "opspilot-demo-service":
            client = self._get_docker()
            if client is None:
                return False, f"复检失败：Docker Socket 不可用，无法核验容器 `{target}` 状态。"
            try:
                container = client.containers.get(target)
                container.reload()
                state = container.attrs.get("State", {})
                running = bool(state.get("Running", False))
                oom_killed = bool(state.get("OOMKilled", False))
                health_status = (state.get("Health") or {}).get("Status", "")
                if running and not oom_killed and health_status != "unhealthy":
                    health_hint = f"，Docker Health={health_status}" if health_status else ""
                    return (
                        True,
                        f"复检通过：自定义业务容器 `{target}` 已恢复 running 状态（OOMKilled=false{health_hint}）。",
                    )
                return (
                    False,
                    f"复检未通过：容器 `{target}` 当前 running={running}, oom_killed={oom_killed}, health={health_status or 'none'}。",
                )
            except Exception as exc:
                return False, f"复检获取容器 `{target}` 状态失败: {exc}"

        health_url = f"{self.cfg.demo_service_url}/health"
        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.get(health_url)
                if resp.status_code == 200:
                    return True, f"复检通过：探活 {health_url} 返回 HTTP 200 OK，业务已恢复正常。"
                return False, f"复检异常：{health_url} 返回 HTTP {resp.status_code}。"
        except Exception as exc:
            return False, f"复检暂未连通 {health_url}: {exc}"

    def verify_proposal(
        self,
        proposal_id: str,
        operator: str = "auto-verify-reconciler",
        reason: str = "",
        skip_delay: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        """
        对运维人员亲手通过原生命令修复后的提案执行只读健康复检（Post-Check）：
        复检通过后自动核销提案、记录审计日志、刷新指标并闭环计算 MTTR。
        """
        proposal = self.db.get_remediation(proposal_id)
        if not proposal:
            raise ValueError(f"未找到修复提案: {proposal_id}")
        if proposal["status"] not in ("pending_approval", "blocked_guardrail"):
            raise ValueError(f"提案当前状态为 {proposal['status']}，无需重复核销")

        action = proposal["action"]
        target = proposal["target"]
        inc_id = proposal["incident_id"]
        risk_level = proposal["risk_level"]

        post_ok, post_detail = self._post_check(action, target=target, skip_delay=skip_delay)
        if not post_ok:
            return False, {**proposal, "post_check_status": "failed", "post_check_detail": post_detail}

        now = time.time()
        exec_msg = reason or "检测到原生修复命令已生效，自动完成健康复检并核销提案。"
        updated = self.db.update_remediation(
            proposal_id,
            status="succeeded",
            approved_by=operator,
            executed_at=now,
            execution_output=exec_msg,
            post_check_status="passed",
            post_check_detail=post_detail,
        )
        self.db.add_audit_log(
            actor=operator,
            event_type="remediation_verified",
            incident_id=inc_id,
            detail=f"自动核销提案 {proposal_id}（{action}）：{exec_msg} | {post_detail}",
        )
        OPSPILOT_REMEDIATIONS_TOTAL.labels(
            action=action, risk_level=risk_level, status="verified_native"
        ).inc()

        inc = self.db.get_incident(inc_id)
        if inc and inc["status"] != "resolved":
            mttr = round(max(1.0, now - inc["created_at"]), 1)
            self.db.update_incident(
                inc_id,
                status="resolved",
                resolved_at=now,
                mttr_seconds=mttr,
                updated_at=now,
            )
            self.db.add_audit_log(
                actor=operator,
                event_type="incident_resolved",
                incident_id=inc_id,
                detail=f"原生命令修复复检通过，事件 {inc_id} 已自动闭环，实测 MTTR = {mttr}s",
            )
        return True, updated  # type: ignore[return-value]

    def reconcile_pending_proposals(self) -> list[str]:
        """
        后台状态自动巡检核销器（Auto-Verify Reconciler）：
        周期检测待处理提案的因果恢复信号，感知运维人员亲手执行原生命令后自动核销闭环，杜绝误判。
        """
        if not self._reconcile_lock.acquire(blocking=False):
            return []
        verified_ids: list[str] = []
        try:
            for proposal in self.db.list_pending_remediations():
                rem_id = proposal["id"]
                action = proposal["action"]
                target = proposal["target"]
                inc = self.db.get_incident(proposal["incident_id"])
                if not inc or inc["status"] in ("resolved", "remediating"):
                    continue

                if action == "clean_temp_logs":
                    cur_mb = self._get_chaos_disk_mb()
                    baseline = proposal.get("baseline_disk_mb")
                    if cur_mb >= 10.0:
                        if baseline is None or baseline < 10.0:
                            self.db.update_remediation(rem_id, baseline_disk_mb=cur_mb)
                        continue
                    if baseline is not None and baseline >= 10.0:
                        ok, _ = self.verify_proposal(
                            rem_id,
                            operator="auto-verify-reconciler",
                            reason=f"自动感知原生清理命令已生效（隔离日志目录由 {baseline:.1f} MB 降至 {cur_mb:.2f} MB）",
                            skip_delay=True,
                        )
                        if ok:
                            verified_ids.append(rem_id)

                elif action == "restart_container":
                    client = self._get_docker()
                    if client is None:
                        continue
                    try:
                        container = client.containers.get(target)
                        container.reload()
                        state = container.attrs.get("State", {})
                        running = bool(state.get("Running", False))
                        started_ts = _parse_docker_timestamp(state.get("StartedAt"))
                    except Exception:
                        continue

                    # 严格因果判定：容器必须处于运行态，且重启/启动时间晚于故障创建时间
                    if running and started_ts > inc["created_at"]:
                        ok, _ = self.verify_proposal(
                            rem_id,
                            operator="auto-verify-reconciler",
                            reason=f"自动感知容器 `{target}` 已通过原生命令重启并恢复运行（启动时间 {datetime.fromtimestamp(started_ts).strftime('%H:%M:%S')}）",
                            skip_delay=True,
                        )
                        if ok:
                            verified_ids.append(rem_id)

                elif action == "reset_demo_chaos":
                    try:
                        with httpx.Client(timeout=3.0) as http_cli:
                            resp = http_cli.get(f"{self.cfg.demo_service_url}/health")
                            if resp.status_code != 200:
                                continue
                            body = resp.json()
                    except Exception:
                        continue

                    last_reset_at = float(body.get("last_reset_at") or 0.0)
                    if last_reset_at > inc["created_at"]:
                        ok, _ = self.verify_proposal(
                            rem_id,
                            operator="auto-verify-reconciler",
                            reason="自动感知演示服务已通过原生命令重置内部故障注入态",
                            skip_delay=True,
                        )
                        if ok:
                            verified_ids.append(rem_id)
        except Exception as exc:
            logger.warning("Auto-Verify Reconciler 巡检异常: %s", exc)
        finally:
            self._reconcile_lock.release()
        return verified_ids
