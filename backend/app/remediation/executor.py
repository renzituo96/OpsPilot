import logging
import re
import threading
import time
import uuid
from datetime import datetime
from typing import Any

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


# 严格预定义的安全动作白名单元数据（绝不允许大模型自由拼接 Shell 字符串）
ACTION_METADATA: dict[str, dict[str, str]] = {
    "restart_container": {
        "default_risk": "L2",
        "label": "优雅重启托管白名单容器",
        "preview_tpl": "docker restart {target}（受白名单、冷却时间与每小时熔断次数保护）",
    },
    "manual_escalation": {
        "default_risk": "L2",
        "label": "转交值班 SRE 人工介入处理",
        "preview_tpl": "宿主机、磁盘或有状态服务等高危场景，不执行自动变更，转交人工按 SOP 排查处理",
    },
}


class RemediationEngine:
    """
    安全自愈与复检引擎（Human-in-the-Loop）：
    - L0 只读诊断：由 AI Agent 自动调用只读工具完成
    - restart_container：严格校验 MANAGED_CONTAINERS 白名单 + 冷却期 + 每小时熔断上限，支持自动自愈或飞书卡片一键审批
    - manual_escalation：宿主机、磁盘、数据库等高风险场景永不自动变更，始终转人工处理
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
        preview = meta["preview_tpl"].format(target=target)

        rem_id = f"REM-{time.strftime('%m%d%H%M')}-{uuid.uuid4().hex[:4].upper()}"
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
                "created_at": time.time(),
            }
        )
        self.db.add_audit_log(
            actor="ai-agent",
            event_type="remediation_proposed",
            incident_id=incident["id"],
            detail=f"生成修复提案 {rem_id}：动作={action}，目标={target}，风险等级={risk_level}",
        )

        # 仅当目标容器明确位于 MANAGED_CONTAINERS 托管白名单内且开启自愈时自动执行，受冷却与熔断护栏保护
        should_auto = (
            action == "restart_container"
            and self.cfg.auto_remediate_l1
            and action in self.cfg.l1_auto_actions
            and target in self.cfg.managed_containers
        )
        if should_auto:
            logger.info("白名单自愈策略命中，自动重启托管容器 %s (%s)", target, rem_id)
            return self.approve_and_execute(
                proposal_id=rem_id,
                operator="auto-l1-policy",
                comment="命中白名单容器自动自愈策略（受白名单/冷却/熔断护栏保护）",
                is_auto=True,
            )

        self.db.update_incident(incident["id"], status="awaiting_approval")
        return proposal

    def _check_guardrails(self, action: str, target: str) -> str | None:
        """
        安全护栏校验：
        1. 动作白名单与容器白名单强校验（仅允许重启 MANAGED_CONTAINERS 列表内的容器）
        2. 冷却期校验（防止短时间重复重启）
        3. 每小时熔断上限校验（防止死循环雪崩）
        """
        if action not in ACTION_METADATA:
            return f"动作 `{action}` 不在安全白名单内，已拒绝执行。"

        if action == "restart_container" and target not in self.cfg.managed_containers:
            return (
                f"容器 `{target}` 不在托管白名单 {self.cfg.managed_containers} 内，安全护栏已拦截！"
                f"如需纳管无状态容器，请先将其加入 `.env` 的 `MANAGED_CONTAINERS`。"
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
                f"防呆校验失败：提案 {proposal_id} 对应动作为 `{action}`，与输入的 `{expected_action}` 不一致，已拒绝执行！"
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

        # 先锁定为 executing 状态，防止 5 秒后台巡检器在复检等待期间并发抢先核销
        self.db.update_remediation(proposal_id, status="executing", approved_by=operator)
        self.db.update_incident(inc_id, status="remediating")
        self.db.add_audit_log(
            actor=operator,
            event_type="remediation_approved",
            incident_id=inc_id,
            detail=f"{'自动' if is_auto else '人工'}批准执行提案 {proposal_id}（{action} -> {target}）。备注：{comment or '无'}",
        )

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
                container.start()
                return True, f"检测到容器 `{target}` 原状态为 {container.status}，已执行拉起启动。"
            except Exception as exc:
                return False, f"重启容器 `{target}` 失败: {exc}"

        return False, f"不支持的动作类型: {action}"

    def _post_check(
        self, action: str, target: str = "", skip_delay: bool = False
    ) -> tuple[bool, str]:
        """通用零代码侵入健康复检：通过 Docker API 核验容器运行态、非 OOMKilled 且 Healthcheck 非 unhealthy。"""
        if not skip_delay:
            delay = max(0, min(self.cfg.post_check_delay_seconds, 12))
            if delay > 0:
                time.sleep(delay)

        if action == "restart_container" and target:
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
                        f"复检通过：容器 `{target}` 已恢复 running 状态（OOMKilled=false{health_hint}）。",
                    )
                return (
                    False,
                    f"复检未通过：容器 `{target}` 当前 running={running}, oom_killed={oom_killed}, health={health_status or 'none'}。",
                )
            except Exception as exc:
                return False, f"复检获取容器 `{target}` 状态失败: {exc}"

        return False, f"无法对目标 `{target}` 执行自动复检，请人工核实业务状态。"

    def verify_proposal(
        self,
        proposal_id: str,
        operator: str = "auto-verify-reconciler",
        reason: str = "",
        skip_delay: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        """对运维人员亲手执行原生重启命令后的提案进行只读健康复检并自动核销闭环。"""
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
        周期检测待处理容器重启提案的严格因果恢复信号（容器 running 且启动时间晚于故障时间），
        感知运维人员亲手执行 `docker restart` 后自动复检核销闭环，杜绝误判与并发竞态。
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

                if action == "restart_container" and target:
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

                    if running and started_ts > inc["created_at"]:
                        ok, _ = self.verify_proposal(
                            rem_id,
                            operator="auto-verify-reconciler",
                            reason=f"自动感知容器 `{target}` 已通过原生命令重启并恢复运行（启动时间 {datetime.fromtimestamp(started_ts).strftime('%H:%M:%S')}）",
                            skip_delay=True,
                        )
                        if ok:
                            verified_ids.append(rem_id)
        except Exception as exc:
            logger.warning("Auto-Verify Reconciler 巡检异常: %s", exc)
        finally:
            self._reconcile_lock.release()
        return verified_ids
