import hmac
import logging
import time
from typing import Any, Callable

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Query

from app.agent.orchestrator import DiagnosticAgent
from app.agent.rag import SOPKnowledgeBase
from app.config import Settings
from app.core.deduplicator import AlertDeduplicator
from app.core.docker_watcher import list_host_containers
from app.db.database import Database
from app.models import (
    AlertmanagerWebhookPayload,
    DiagnosisReport,
    PolicyUpdateRequest,
    ResolveIncidentRequest,
    SilenceCreateRequest,
)
from app.notify.notifier import Notifier
from app.remediation.executor import RemediationEngine

logger = logging.getLogger("opspilot.api")


def verify_admin_token(provided: str | None, expected: str) -> bool:
    if not expected:
        return True
    if not provided:
        return False
    return hmac.compare_digest(provided.strip(), expected)


def build_diagnosis_pipeline(
    *,
    cfg: Settings,
    db: Database,
    agent: DiagnosticAgent,
    remediator: RemediationEngine,
    notifier: Notifier,
) -> Callable[[str, bool], None]:
    """构造单次诊断与二分处置流水线（并发防重入由外层 per-incident 锁保证）。"""

    def _run_diagnosis_pipeline(incident_id: str, force: bool = False) -> None:
        inc = db.get_incident(incident_id)
        if not inc or inc["status"] == "resolved":
            return
        if not force and inc["status"] != "open":
            return

        inc = dict(inc)
        silence = db.is_silenced(inc["service"], inc.get("container") or "")
        if silence is not None:
            db.resolve_incident(
                incident_id, operator="silence-guard",
                comment=f"处于维护静默窗口 {silence['id']}，不触发诊断与干预", source="silenced",
            )
            return

        is_external = bool(remediator._is_external_incident(inc)) if hasattr(remediator, "_is_external_incident") else False
        if is_external:
            inc["external"] = True

        # 生命周期前置守卫：本机容器目标已不存在时静默延迟/关闭事件，避免对已删除容器浪费 LLM 调用并误发 P1
        if (
            inc.get("container")
            and not is_external
            and inc.get("service") != "cloud-host"
            and hasattr(remediator, "_inspect_container")
            and hasattr(remediator, "_get_docker")
            and remediator._get_docker() is not None
        ):
            c_now = remediator._inspect_container(str(inc["container"]))
            if c_now is None:
                age_s = time.time() - float(inc.get("created_at") or time.time())
                if age_s >= 20.0:
                    db.resolve_incident(
                        incident_id, operator="lifecycle-guard",
                        comment="诊断前确认目标容器已不存在（已删除/替换），跳过诊断与告警自动关单。", source="container-removed",
                    )
                db.add_audit_log(
                    actor="system", event_type="container_missing_skipped", incident_id=incident_id,
                    detail=f"目标容器 {inc['container']} 不存在（事件年龄 {age_s:.1f}s），未调用大模型且未触发告警。",
                )
                return

        db.update_incident(incident_id, status="diagnosing")
        db.add_audit_log(
            actor="ai-agent",
            event_type="diagnosis_started",
            incident_id=incident_id,
            detail=f"启动并发只读取证与大模型根因诊断（模型={cfg.llm_model}）",
        )
        try:
            raw_alerts = db.list_raw_alerts(incident_id=incident_id, limit=20)
            report = agent.diagnose(inc, raw_alerts)
            now = time.time()
            db.update_incident(
                incident_id,
                diagnosis=report.model_dump(),
                diagnosed_at=now,
            )
            db.add_audit_log(
                actor="ai-agent",
                event_type="diagnosis_completed",
                incident_id=incident_id,
                detail=(
                    f"诊断完成（耗时 {report.diagnosis_duration_ms}ms，模型 {report.model_name}，"
                    f"Tokens {report.prompt_tokens + report.completion_tokens}，failure_class={report.failure_class}）"
                ),
            )
            # 诊断期间可能已被人工修复或监控恢复闭环
            latest = db.get_incident(incident_id) or inc
            if latest["status"] == "resolved":
                return
            # force 仅强制重算诊断与护栏动作，通知仍走分类去重（避免手动重诊断造成重复红卡/降级刷屏）
            remediator.handle_diagnosis(latest, report, force_notify=False)
        except Exception as exc:
            logger.exception("事件 %s 大模型诊断/处置异常: %s", incident_id, exc)
            db.add_audit_log(
                actor="system",
                event_type="diagnosis_failed",
                incident_id=incident_id,
                detail=f"大模型诊断流程失败：{exc}",
            )
            # 兜底铁律：大模型未配置或调用失败时绝不盲目执行自动变更，直接升级人工告警
            try:
                cur = db.get_incident(incident_id) or inc
                if cur["status"] != "resolved":
                    err_report = DiagnosisReport(
                        summary=cur.get("title") or "大模型诊断失败",
                        root_cause=f"大模型根因诊断未能完成（原因：{exc}）。系统已按安全底线停止一切自动重启/清理动作，故障需人工介入处理。",
                        impact="故障影响面待人工核实",
                        failure_class="llm_diagnosis_failed",
                        action_reason="大模型服务不可用或配置缺失，系统仅支持大模型诊断，已转人工处理。",
                        model_name=cfg.llm_model,
                        manual_steps=[
                            f"检查大模型配置与服务状态：LLM_BASE_URL={cfg.llm_base_url}, LLM_MODEL={cfg.llm_model}，确认 LLM_API_KEY 有效且未欠费",
                            "查看后端详细错误日志：docker logs --tail 100 opspilot-backend",
                            f"大模型恢复后如需重新由 AI 诊断，可调用 POST /api/v1/incidents/{incident_id}/diagnose",
                            f"业务排查参考：docker logs --tail 100 {cur.get('container') or cur['service']}（如为容器服务）",
                        ],
                    )
                    remediator.escalate_llm_diagnosis_failure(
                        incident_id,
                        err_report,
                        reason="大模型诊断失败（系统仅使用大模型诊断，无本地规则降级），已停止自动处置并立即升级人工。",
                    )
            except Exception as inner:
                logger.error("异常兜底告警发送失败: %s", inner)

    return _run_diagnosis_pipeline


def build_router(
    *,
    cfg: Settings,
    db: Database,
    deduplicator: AlertDeduplicator,
    kb: SOPKnowledgeBase,
    agent: DiagnosticAgent,
    remediator: RemediationEngine,
    notifier: Notifier,
    discovery: Any = None,
    handle_alerts: Callable[[list], Any] | None = None,
    run_diagnosis_pipeline: Callable[[str, bool], None] | None = None,
    submit_diagnosis: Callable[[list[str], bool], None] | None = None,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["OpsPilot"])
    pipeline_fn = run_diagnosis_pipeline or build_diagnosis_pipeline(
        cfg=cfg, db=db, agent=agent, remediator=remediator, notifier=notifier
    )

    def _require_admin(token: str | None) -> None:
        if not verify_admin_token(token, cfg.api_admin_token):
            raise HTTPException(
                status_code=403,
                detail="接口鉴权失败：请在请求头提供正确的 X-OpsPilot-Token",
            )

    @router.post("/alerts/webhook")
    def receive_alertmanager_webhook(
        payload: AlertmanagerWebhookPayload,
        background_tasks: BackgroundTasks,
        x_opspilot_token: str | None = Header(default=None),
        authorization: str | None = Header(default=None),
    ) -> dict[str, Any]:
        """接收 Prometheus Alertmanager 告警推送，校验共享 Token（支持 X-OpsPilot-Token 或 Bearer Token）。"""
        provided = x_opspilot_token
        if not provided and authorization and authorization.strip().lower().startswith("bearer "):
            provided = authorization.strip()[7:].strip()
        _require_admin(provided)

        if not payload.alerts:
            return {"status": "ignored", "message": "Empty alerts payload"}

        # 入口侧过滤显式 managed:false 或平台自保护对象（外部 URL 服务与宿主机告警不受影响）
        disc = getattr(remediator, "discovery", None)
        if disc is not None and hasattr(disc, "resolve_container_config"):
            kept_alerts = []
            for al in payload.alerts:
                lbls = al.labels or {}
                if str(lbls.get("external") or "").lower() in ("1", "true", "yes"):
                    kept_alerts.append(al)
                    continue
                target_name = str(lbls.get("container") or lbls.get("service") or lbls.get("name") or "").strip()
                if target_name and not target_name.startswith("cloud-host") and target_name != "cloud-host":
                    try:
                        sc = disc.resolve_container_config(target_name, labels=lbls, image=str(lbls.get("image") or ""))
                        if not sc.get("managed", True) or str(sc.get("tier") or "") == "self":
                            continue
                    except Exception:
                        pass
                kept_alerts.append(al)
            payload = payload.model_copy(update={"alerts": kept_alerts})
            if not payload.alerts:
                return {"status": "ignored", "message": "All alerts filtered by managed/self protection"}

        if handle_alerts is not None:
            result = handle_alerts(payload.alerts)
            return {
                "status": "ok",
                "received": result.received,
                "created_incidents": result.created_incidents,
                "converged_incidents": result.converged_incidents,
                "resolved_incidents": result.resolved_incidents,
                "silenced_count": result.silenced_count,
            }

        result = deduplicator.process_alerts(payload.alerts)
        for inc_id in list(dict.fromkeys(result.created_incidents + result.converged_incidents)):
            background_tasks.add_task(pipeline_fn, inc_id, False)
        return {
            "status": "ok",
            "received": result.received,
            "created_incidents": result.created_incidents,
            "converged_incidents": result.converged_incidents,
            "resolved_incidents": result.resolved_incidents,
            "silenced_count": result.silenced_count,
        }

    @router.get("/services")
    def list_services_health(
        probe: bool = Query(default=True, description="是否实时执行主动探活体检"),
        include_unmanaged: bool = Query(default=False, description="是否包含被忽略/自保护容器及跳过原因"),
    ) -> dict[str, Any]:
        """纳管体检接口：核验服务探活可达性、tier 分级、归属团队与 Prometheus FileSD 同步状态。"""
        if discovery is None:
            return {"items": [], "total": 0, "docker_available": False}
        res = discovery.discover_and_sync(probe=probe, attach_networks=True)
        items = res["services"] if include_unmanaged else [s for s in res["services"] if s["managed"]]
        ok_count = sum(1 for s in items if s.get("check_status") == "OK")
        return {
            "items": items,
            "total": len(items),
            "ok_count": ok_count,
            "managed_count": res.get("managed_count", 0),
            "docker_available": res.get("docker_available", False),
            "filesd": res.get("filesd", {}),
            "synced_at": res.get("synced_at"),
        }

    @router.post("/services/sync")
    def force_sync_services(x_opspilot_token: str | None = Header(default=None)) -> dict[str, Any]:
        _require_admin(x_opspilot_token)
        if discovery is None:
            return {"status": "skipped", "reason": "discovery unavailable"}
        res = discovery.discover_and_sync(probe=False, attach_networks=True)
        return {"status": "ok", "managed_count": res.get("managed_count"), "filesd": res.get("filesd")}

    @router.get("/containers")
    def list_discovered_containers(include_stopped: bool = Query(default=True)) -> dict[str, Any]:
        client = remediator._get_docker()
        items = list_host_containers(client, include_stopped=include_stopped) if client is not None else []
        cleaned = []
        for item in items:
            if discovery is not None:
                sc = discovery.resolve_container_config(
                    item["container"], labels={}, image=item.get("image", "")
                )
                item["tier"] = sc["tier"]
                item["owner"] = sc["owner"] or item.get("owner", "")
                item["managed"] = sc["managed"]
            item.pop("labels", None)
            cleaned.append(item)
        return {"items": cleaned, "total": len(cleaned), "docker_available": client is not None}

    @router.get("/dashboard/stats")
    def get_dashboard_stats() -> dict[str, Any]:
        stats = db.get_dashboard_stats()
        stats.pop("status_severity_counts", None)
        stats.update(
            {
                "llm_configured": bool(cfg.llm_api_key),
                "llm_model": cfg.llm_model,
                "auto_remediate_enabled": cfg.auto_remediate_enabled,
                "docker_watch_enabled": cfg.docker_watch_enabled,
                "kb_doc_count": len(kb.list_documents()),
                "active_silences": len(db.list_silences(active_only=True)),
                "feishu_webhook_configured": bool(cfg.feishu_webhook),
                "dingtalk_configured": bool(cfg.dingtalk_webhook),
                "wecom_configured": bool(cfg.wecom_webhook),
            }
        )
        return stats

    @router.get("/incidents")
    def list_incidents(
        status: str | None = Query(default=None),
        active_only: bool = Query(default=False),
        limit: int = Query(default=30, ge=1, le=200),
    ) -> dict[str, Any]:
        items = db.list_incidents(limit=limit, status=status, active_only=active_only)
        rem_map = db.list_remediations_batch([i["id"] for i in items], per_incident_limit=3)
        for item in items:
            item["remediations"] = rem_map.get(item["id"], [])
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
        dry_run: bool = Query(default=False, description="仅刷新 AI 诊断报告，不执行任何自动处置或推送通知"),
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(x_opspilot_token)
        inc = db.get_incident(incident_id)
        if not inc:
            raise HTTPException(status_code=404, detail=f"事件 {incident_id} 不存在")
        if inc["status"] == "resolved":
            raise HTTPException(status_code=400, detail="事件已闭环，无需重复诊断")
        if dry_run:
            report = agent.diagnose(inc, db.list_raw_alerts(incident_id=incident_id, limit=20))
            db.update_incident(incident_id, diagnosis=report.model_dump(), diagnosed_at=time.time())
            db.add_audit_log(actor="sre-dry-run", event_type="diagnosis_dry_run", incident_id=incident_id, detail="仅重新诊断（dry_run=true），未执行处置与通知")
            return {"status": "dry_run", "incident": db.get_incident(incident_id), "remediations": db.list_remediations(incident_id=incident_id, limit=5)}
        pipeline_fn(incident_id, True)
        return {
            "status": "ok",
            "incident": db.get_incident(incident_id),
            "remediations": db.list_remediations(incident_id=incident_id, limit=5),
        }

    @router.post("/incidents/{incident_id}/resolve")
    def resolve_incident_manually(
        incident_id: str,
        background_tasks: BackgroundTasks,
        req: ResolveIncidentRequest | None = None,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(x_opspilot_token)
        body = req or ResolveIncidentRequest()
        inc_before = db.get_incident(incident_id)
        if not inc_before:
            raise HTTPException(status_code=404, detail=f"事件 {incident_id} 不存在")
        updated, _, just_closed = db.resolve_incident(
            incident_id, operator=body.operator, comment=body.comment, source="manual"
        )
        if updated and just_closed and inc_before.get("escalated_at") is not None and background_tasks is not None:
            background_tasks.add_task(
                notifier.send_recovery_notice,
                updated,
                body.comment,
                "",
                recovery_source=f"人工确认结单（{body.operator}）",
            )
        return {"status": "ok", "incident": updated}

    @router.get("/remediations")
    def list_remediations(
        incident_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
    ) -> dict[str, Any]:
        return {"items": db.list_remediations(incident_id=incident_id, limit=limit)}

    # --- 发布维护窗口静默 Silence ---

    @router.post("/silences")
    def create_silence(
        req: SilenceCreateRequest,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(x_opspilot_token)
        now = time.time()
        starts_at = float(req.starts_at) if req.starts_at is not None else now
        if req.ends_at is not None:
            ends_at = float(req.ends_at)
        else:
            ends_at = starts_at + float(req.duration_minutes or 15) * 60.0
        if ends_at <= starts_at:
            raise HTTPException(status_code=400, detail="静默结束时间必须晚于开始时间")
        svc = (req.service or "*").strip() or "*"
        sil = db.create_silence(
            service=svc, starts_at=starts_at, ends_at=ends_at,
            reason=req.reason, created_by=req.operator,
        )
        return {"status": "ok", "silence": sil}

    @router.get("/silences")
    def list_silences(
        active_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, Any]:
        items = db.list_silences(active_only=active_only, limit=limit)
        return {"items": items, "total": len(items)}

    @router.post("/silences/{silence_id}/cancel")
    def cancel_silence_post(
        silence_id: str, x_opspilot_token: str | None = Header(default=None)
    ) -> dict[str, Any]:
        _require_admin(x_opspilot_token)
        updated = db.cancel_silence(silence_id)
        if not updated:
            raise HTTPException(status_code=404, detail=f"静默规则 {silence_id} 不存在")
        return {"status": "ok", "silence": updated}

    @router.delete("/silences/{silence_id}")
    def cancel_silence_delete(
        silence_id: str, x_opspilot_token: str | None = Header(default=None)
    ) -> dict[str, Any]:
        return cancel_silence_post(silence_id, x_opspilot_token)

    # --- 策略与系统管理 ---

    @router.get("/policy")
    def get_policy() -> dict[str, Any]:
        return {
            "auto_remediate_enabled": cfg.auto_remediate_enabled,
            "ai_confidence_threshold": cfg.ai_confidence_threshold,
            "remediation_cooldown_seconds": cfg.remediation_cooldown_seconds,
            "remediation_max_per_hour": cfg.remediation_max_per_hour,
            "disk_cleanup_cooldown_seconds": cfg.disk_cleanup_cooldown_seconds,
            "disk_usage_threshold_percent": cfg.disk_usage_threshold_percent,
            "post_check_delay_seconds": cfg.post_check_delay_seconds,
            "docker_watch_enabled": cfg.docker_watch_enabled,
            "docker_events_enabled": cfg.docker_events_enabled,
            "llm_configured": bool(cfg.llm_api_key),
            "llm_model": cfg.llm_model,
            "admin_token_required": bool(cfg.api_admin_token),
        }

    @router.put("/policy")
    def update_policy(
        req: PolicyUpdateRequest,
        x_opspilot_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        _require_admin(x_opspilot_token)
        if req.auto_remediate_enabled is not None:
            cfg.auto_remediate_enabled = req.auto_remediate_enabled
            db.set_state("auto_remediate_enabled", "true" if req.auto_remediate_enabled else "false")
        actor = (req.operator or "sre-oncall").strip()[:64] or "sre-oncall"
        db.add_audit_log(
            actor=actor,
            event_type="policy_updated",
            detail=f"更新自动自愈总开关：auto_remediate_enabled={cfg.auto_remediate_enabled}",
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
        _require_admin(x_opspilot_token)
        info = kb.reload()
        db.add_audit_log(actor="sre-oncall", event_type="kb_reloaded", detail=f"手动热重载 SOP 知识库：{info['count']} 篇")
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
        _require_admin(x_opspilot_token)
        result = db.prune_history(older_than_days=days)
        db.add_audit_log(actor="sre-cli", event_type="history_pruned", detail=f"执行历史数据清理（保留 {days} 天）：{result}")
        return {"status": "ok", "retention_days": days, **result}

    return router
