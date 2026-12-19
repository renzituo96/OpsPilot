import logging
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Query, Request

from app.agent.orchestrator import DiagnosticAgent
from app.agent.rag import SOPKnowledgeBase
from app.config import Settings
from app.core.deduplicator import AlertDeduplicator
from app.db.database import Database
from app.models import (
    AlertmanagerWebhookPayload,
    ApprovalRequest,
    ChatOpsCommandRequest,
    PolicyUpdateRequest,
)
from app.notify.chatops import (
    ChatOpsCommandRouter,
    ChatOpsNotifier,
    verify_dingtalk_signature,
    verify_shared_token,
)
from app.notify.feishu_cards import parse_feishu_text_content
from app.remediation.executor import RemediationEngine

logger = logging.getLogger("opspilot.api")


def build_router(
    cfg: Settings,
    db: Database,
    deduplicator: AlertDeduplicator,
    kb: SOPKnowledgeBase,
    agent: DiagnosticAgent,
    remediator: RemediationEngine,
    notifier: ChatOpsNotifier,
    chatops_router: ChatOpsCommandRouter,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["OpsPilot"])

    def _require_admin_token(token: str | None) -> None:
        """若配置了 API_ADMIN_TOKEN，则所有写操作与控制类接口强制校验 X-OpsPilot-Token。"""
        if not verify_shared_token(token, cfg.api_admin_token):
            raise HTTPException(
                status_code=403,
                detail="管理接口鉴权失败：请在请求头提供正确的 X-OpsPilot-Token",
            )

    def _run_diagnosis_pipeline(incident_id: str) -> None:
        """后台异步执行 AI 只读取证、根因分析、生成分级修复提案与可选 ChatOps 推送。"""
        inc = db.get_incident(incident_id)
        if not inc or inc["status"] == "resolved":
            return

        db.update_incident(incident_id, status="diagnosing")
        db.add_audit_log(
            actor="ai-agent",
            event_type="diagnosis_started",
            incident_id=incident_id,
            detail=f"启动 AI 只读取证排障流程（模式={cfg.effective_llm_mode}）",
        )
        try:
            raw_alerts = db.list_raw_alerts(incident_id=incident_id, limit=20)
            report = agent.diagnose(inc, raw_alerts)
            db.update_incident(incident_id, diagnosis=report.model_dump())
            db.add_audit_log(
                actor="ai-agent",
                event_type="diagnosis_completed",
                incident_id=incident_id,
                detail=(
                    f"根因分析完成（耗时 {report.diagnosis_duration_ms}ms，调用 {len(report.tool_traces)} 次只读工具，"
                    f"命中 SOP: {', '.join(report.matched_sops) or '无'}）"
                ),
            )
            updated_inc = db.get_incident(incident_id) or inc
            proposal = remediator.create_proposal_from_diagnosis(updated_inc, report)
            latest_inc = db.get_incident(incident_id) or updated_inc
            notifier.send_incident_report(latest_inc, report, proposal)
        except Exception as exc:
            logger.exception("事件 %s 诊断流程异常: %s", incident_id, exc)
            db.update_incident(incident_id, status="open")
            db.add_audit_log(
                actor="ai-agent",
                event_type="diagnosis_failed",
                incident_id=incident_id,
                detail=f"诊断过程异常：{exc}",
            )

    @router.post("/alerts/webhook")
    def receive_alertmanager_webhook(
        payload: AlertmanagerWebhookPayload,
        background_tasks: BackgroundTasks,
    ) -> dict[str, Any]:
        """接收 Prometheus Alertmanager Webhook 推送，完成降噪收敛并异步触发 AI 诊断。"""
        if not payload.alerts:
            return {"status": "ignored", "message": "Empty alerts payload"}

        result = deduplicator.process_alerts(payload.alerts)
        for inc_id in result.created_incidents:
            background_tasks.add_task(_run_diagnosis_pipeline, inc_id)
        for inc_id in result.resolved_incidents:
            inc = db.get_incident(inc_id)
            if inc:
                background_tasks.add_task(
                    notifier.send_resolution_notice,
                    inc,
                    "Alertmanager 确认全部关联告警已恢复正常。",
                    "监控指标已回归正常水位。",
                )

        return {
            "status": "ok",
            "received": result.received,
            "created_incidents": result.created_incidents,
            "converged_incidents": result.converged_incidents,
            "resolved_incidents": result.resolved_incidents,
        }

    @router.get("/dashboard/stats")
    def get_dashboard_stats() -> dict[str, Any]:
        stats = db.get_dashboard_stats()
        stats["llm_mode"] = cfg.effective_llm_mode
        stats["llm_model"] = cfg.llm_model if cfg.effective_llm_mode == "llm" else "opspilot-deterministic-v1"
        stats["auto_remediate_l1"] = cfg.auto_remediate_l1
        stats["l1_auto_actions"] = cfg.l1_auto_actions
        stats["kb_doc_count"] = len(kb.list_documents())
        stats["chatops_provider"] = "feishu_app" if cfg.feishu_app_enabled else cfg.chatops_provider
        stats["feishu_ws_enabled"] = cfg.feishu_app_enabled
        stats["feishu_chat_id"] = cfg.feishu_chat_id or db.get_state("feishu_default_chat_id") or ""
        return stats

    @router.get("/incidents")
    def list_incidents(
        status: str | None = Query(default=None),
        active_only: bool = Query(default=False),
        limit: int = Query(default=30, ge=1, le=200),
    ) -> dict[str, Any]:
        items = db.list_incidents(limit=limit, status=status, active_only=active_only)
        # 附带最新一条修复提案状态，方便查询待处理提案
        for item in items:
            rems = db.list_remediations(incident_id=item["id"], limit=3)
            item["remediations"] = rems
        return {"items": items, "total": len(items)}

    @router.get("/incidents/{incident_id}")
    def get_incident_detail(incident_id: str) -> dict[str, Any]:
        inc = db.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail=f"事件 {incident_id} 不存在")
        return {
            "incident": inc,
            "raw_alerts": db.list_raw_alerts(incident_id=incident_id, limit=50),
            "remediations": db.list_remediations(incident_id=incident_id, limit=10),
            "audit_logs": db.list_audit_logs(incident_id=incident_id, limit=50),
        }

    @router.post("/incidents/{incident_id}/diagnose")
    def trigger_re_diagnosis(
        incident_id: str,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """手动触发同步重新诊断（便于修改 SOP 或切换大模型后即时复测）。"""
        _require_admin_token(x_opspilot_token)
        inc = db.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail=f"事件 {incident_id} 不存在")
        _run_diagnosis_pipeline(incident_id)
        return {
            "status": "ok",
            "incident": db.get_incident(incident_id),
            "remediations": db.list_remediations(incident_id=incident_id, limit=5),
        }

    @router.post("/incidents/{incident_id}/resolve")
    def resolve_incident_manually(
        incident_id: str,
        req: ApprovalRequest | None = None,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin_token(x_opspilot_token)
        operator = req.operator if req else "sre-oncall"
        comment = req.comment if req else "人工核验业务已恢复"
        updated, _ = db.resolve_incident(
            incident_id, operator=operator, comment=comment, detail_prefix="人工关闭事件"
        )
        if not updated:
            raise HTTPException(status_code=404, detail=f"事件 {incident_id} 不存在")
        return {"status": "ok", "incident": updated}

    @router.get("/remediations")
    def list_remediations(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {"items": db.list_remediations(limit=limit)}

    @router.post("/remediations/{proposal_id}/approve")
    def approve_remediation(
        proposal_id: str,
        req: ApprovalRequest | None = None,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin_token(x_opspilot_token)
        operator = req.operator if req else "sre-oncall"
        comment = req.comment if req else ""
        expected_action = req.expected_action if req else None
        try:
            updated = remediator.approve_and_execute(
                proposal_id=proposal_id,
                operator=operator,
                comment=comment,
                is_auto=False,
                expected_action=expected_action,
            )
            return {
                "status": "ok",
                "remediation": updated,
                "incident": db.get_incident(updated["incident_id"]),
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/remediations/{proposal_id}/verify")
    def verify_remediation(
        proposal_id: str,
        req: ApprovalRequest | None = None,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """对亲手执行原生命令后的提案立即触发健康复检与核销（后台巡检器每 5 秒亦会自动执行）。"""
        _require_admin_token(x_opspilot_token)
        operator = req.operator if req else "sre-manual-native"
        comment = req.comment if req else "人工执行原生命令后触发健康复检"
        try:
            passed, updated = remediator.verify_proposal(
                proposal_id=proposal_id,
                operator=operator,
                reason=comment,
                skip_delay=True,
            )
            return {
                "status": "ok" if passed else "not_recovered",
                "passed": passed,
                "remediation": updated,
                "incident": db.get_incident(updated["incident_id"]),
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.post("/remediations/{proposal_id}/reject")
    def reject_remediation(
        proposal_id: str,
        req: ApprovalRequest | None = None,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin_token(x_opspilot_token)
        operator = req.operator if req else "sre-oncall"
        comment = req.comment if req else ""
        try:
            updated = remediator.reject_proposal(
                proposal_id=proposal_id, operator=operator, comment=comment
            )
            return {"status": "ok", "remediation": updated}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @router.get("/policy")
    def get_policy() -> dict[str, Any]:
        return {
            "auto_remediate_l1": cfg.auto_remediate_l1,
            "l1_auto_actions": cfg.l1_auto_actions,
            "remediation_cooldown_seconds": cfg.remediation_cooldown_seconds,
            "remediation_max_per_hour": cfg.remediation_max_per_hour,
            "managed_containers": cfg.managed_containers,
            "llm_mode": cfg.effective_llm_mode,
            "llm_model": cfg.llm_model if cfg.effective_llm_mode == "llm" else "opspilot-deterministic-v1",
            "admin_token_required": bool(cfg.api_admin_token),
        }

    @router.put("/policy")
    def update_policy(
        req: PolicyUpdateRequest,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """运行时动态切换 L1 自动自愈开关并持久化至 SQLite（重启不丢失），供 Grafana 开关与 API 调用。"""
        _require_admin_token(x_opspilot_token)
        if req.auto_remediate_l1 is not None:
            cfg.auto_remediate_l1 = req.auto_remediate_l1
            db.set_state("auto_remediate_l1", "true" if req.auto_remediate_l1 else "false")
        if req.l1_auto_actions is not None:
            allowed_auto = {"restart_container"}
            cfg.l1_auto_actions = [a for a in req.l1_auto_actions if a in allowed_auto]
        actor = (req.operator or "sre-oncall").strip()[:64] or "sre-oncall"
        db.add_audit_log(
            actor=actor,
            event_type="policy_updated",
            detail=f"更新风控策略：auto_remediate_l1={cfg.auto_remediate_l1}, l1_auto_actions={cfg.l1_auto_actions}",
        )
        return get_policy()

    @router.get("/knowledge-base")
    def list_knowledge_base() -> dict[str, Any]:
        return {
            "kb_dir": str(cfg.knowledge_base_dir),
            "last_loaded_at": kb.last_loaded_at,
            "documents": kb.list_documents(),
        }

    @router.post("/knowledge-base/reload")
    def reload_knowledge_base(
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin_token(x_opspilot_token)
        info = kb.reload()
        db.add_audit_log(
            actor="sre-oncall",
            event_type="kb_reloaded",
            detail=f"重新加载 SOP 知识库，共索引 {info['count']} 篇文档：{', '.join(info['files'])}",
        )
        return {"status": "ok", **info}

    @router.get("/audit-logs")
    def list_audit_logs(
        incident_id: str | None = Query(default=None),
        limit: int = Query(default=30, ge=1, le=300),
    ) -> dict[str, Any]:
        return {"items": db.list_audit_logs(incident_id=incident_id, limit=limit)}

    @router.post("/maintenance/prune")
    def prune_history_records(
        days: int = Query(default=30, ge=0, le=3650),
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """按保留天数安全清理已闭环历史记录与旧日志（绝不删除活跃故障），并回收 SQLite 空间。"""
        _require_admin_token(x_opspilot_token)
        result = db.prune_history(older_than_days=days)
        db.add_audit_log(
            actor="sre-cli",
            event_type="history_pruned",
            detail=(
                f"执行历史数据清理（保留策略={days}天）：清理已闭环事件 {result['deleted_incidents']} 条、"
                f"原始告警 {result['deleted_raw_alerts']} 条、审计日志 {result['deleted_audit_logs']} 条"
            ),
        )
        return {"status": "ok", "retention_days": days, **result}

    # --- 双向 ChatOps 群聊指令回调接口（飞书 / 钉钉 / 企业微信 / 通用开放接口） ---

    @router.post("/chatops/command")
    def handle_generic_chatops_command(
        req: ChatOpsCommandRequest,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """通用双向指令入口（供 Swagger / curl / 自定义机器人直接发消息指挥 AI 修复或清理历史）。"""
        if not verify_shared_token(x_opspilot_token, cfg.chatops_verify_token):
            raise HTTPException(status_code=403, detail="ChatOps Token 校验失败")
        return chatops_router.handle_message(
            raw_text=req.text, operator=req.operator, push_reply=req.push_reply
        )

    @router.post("/chatops/feishu")
    async def handle_feishu_callback(request: Request) -> dict[str, Any]:
        """
        飞书事件订阅 HTTP 回调：
        - 自动响应首次绑定时的 url_verification challenge 校验
        - 校验 CHATOPS_VERIFY_TOKEN 与 event_id 防重放
        - 解析群聊消息指令并执行，将结果主动回推飞书群
        """
        body = await request.json()
        if body.get("type") == "url_verification" or "challenge" in body:
            token = body.get("token")
            if not verify_shared_token(token, cfg.chatops_verify_token):
                raise HTTPException(status_code=403, detail="Feishu verification token mismatch")
            return {"challenge": body.get("challenge", "")}

        header = body.get("header") or {}
        token = header.get("token") or body.get("token")
        if not verify_shared_token(token, cfg.chatops_verify_token):
            raise HTTPException(status_code=403, detail="Feishu verification token mismatch")

        event_id = header.get("event_id") or body.get("uuid")
        if chatops_router.is_duplicate_event(event_id):
            return {"status": "duplicate_ignored", "event_id": event_id}

        event = body.get("event") or {}
        msg = event.get("message") or {}
        text = parse_feishu_text_content(msg.get("content"))

        sender_id = (
            ((event.get("sender") or {}).get("sender_id") or {}).get("open_id") or "feishu-sre"
        )
        res = chatops_router.handle_message(
            raw_text=text,
            operator=f"feishu:{sender_id}",
            push_reply=True,
            chat_id=msg.get("chat_id"),
            chat_type=msg.get("chat_type"),
        )
        return {"code": 0, "msg": "ok", **res}

    @router.post("/chatops/dingtalk")
    async def handle_dingtalk_callback(
        request: Request,
        timestamp: str | None = Header(default=None),
        sign: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """
        钉钉 Outgoing 机器人回调：
        - 校验标准 HMAC-SHA256 签名（配置 CHATOPS_SIGN_SECRET 时生效）
        - 直接返回钉钉 Markdown 回复，钉钉群内自动呈现机器人答复
        """
        if not verify_dingtalk_signature(timestamp, sign, cfg.chatops_sign_secret):
            raise HTTPException(status_code=403, detail="DingTalk signature verification failed")

        body = await request.json()
        msg_id = body.get("msgId")
        if chatops_router.is_duplicate_event(msg_id):
            return {"msgtype": "empty"}

        text = ((body.get("text") or {}).get("content")) or ""
        sender = body.get("senderNick") or body.get("senderStaffId") or "dingtalk-sre"
        res = chatops_router.handle_message(
            raw_text=text, operator=f"dingtalk:{sender}", push_reply=False
        )
        return {
            "msgtype": "markdown",
            "markdown": {
                "title": res["title"],
                "text": f"### {res['title']}\n\n{res['reply']}",
            },
        }

    @router.post("/chatops/wecom")
    async def handle_wecom_callback(
        request: Request,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """企业微信机器人/网关回调适配器：解析文本指令并回推执行结果。"""
        body = await request.json()
        token = x_opspilot_token or body.get("token")
        if not verify_shared_token(token, cfg.chatops_verify_token):
            raise HTTPException(status_code=403, detail="WeCom token verification failed")

        msg_id = body.get("MsgId") or body.get("msgid")
        if chatops_router.is_duplicate_event(msg_id):
            return {"status": "duplicate_ignored"}

        raw_text_field = body.get("text")
        text = (
            body.get("Content")
            or (raw_text_field.get("content") if isinstance(raw_text_field, dict) else raw_text_field)
            or ""
        )
        sender = body.get("FromUserName") or body.get("operator") or "wecom-sre"
        return chatops_router.handle_message(
            raw_text=str(text), operator=f"wecom:{sender}", push_reply=True
        )

    return router
