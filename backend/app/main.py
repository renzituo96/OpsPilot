import logging
import threading
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.agent.orchestrator import DiagnosticAgent
from app.agent.rag import SOPKnowledgeBase
from app.agent.tools import InvestigationToolset
from app.api.routes import build_router
from app.config import Settings, settings
from app.core.deduplicator import AlertDeduplicator
from app.core.metrics import sync_metrics_from_store
from app.db.database import Database
from app.notify.chatops import ChatOpsCommandRouter, ChatOpsNotifier
from app.notify.feishu_ws import FeishuLongConnectionRunner
from app.remediation.executor import RemediationEngine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("opspilot")


def create_app(cfg: Settings | None = None, enable_reconciler: bool = True) -> FastAPI:
    active_cfg = cfg or settings

    db = Database(active_cfg.database_path)
    saved_auto = db.get_state("auto_remediate_l1")
    if saved_auto in ("true", "false"):
        active_cfg.auto_remediate_l1 = saved_auto == "true"
    kb = SOPKnowledgeBase(active_cfg.knowledge_base_dir)
    deduplicator = AlertDeduplicator(db=db, cfg=active_cfg)
    toolset = InvestigationToolset(cfg=active_cfg, kb=kb)
    agent = DiagnosticAgent(cfg=active_cfg, toolset=toolset)
    remediator = RemediationEngine(db=db, cfg=active_cfg)
    notifier = ChatOpsNotifier(cfg=active_cfg, db=db)
    chatops_router = ChatOpsCommandRouter(
        cfg=active_cfg, db=db, remediator=remediator, notifier=notifier, agent=agent
    )
    feishu_ws = FeishuLongConnectionRunner(
        cfg=active_cfg, db=db, notifier=notifier, chatops_router=chatops_router
    )

    stop_event = threading.Event()

    def _reconciler_loop() -> None:
        interval = max(2, active_cfg.reconcile_interval_seconds)
        retention_days = max(1, active_cfg.data_retention_days)
        last_prune_ts = 0.0
        logger.info(
            "Background controller started (interval=%ds, retention=%dd, kb_autowatch=on)",
            interval,
            retention_days,
        )
        while not stop_event.wait(interval):
            # 1) 自动感知原生修复命令并复检核销 + 推送恢复闭环通知
            verified = remediator.reconcile_pending_proposals()
            if verified:
                logger.info("Auto-Verify Reconciler 自动核销闭环提案: %s", verified)
                for rem_id in verified:
                    rem = db.get_remediation(rem_id)
                    if rem:
                        inc = db.get_incident(rem["incident_id"])
                        if inc:
                            notifier.send_resolution_notice(
                                inc,
                                rem.get("execution_output") or "后台自动感知原生修复生效并完成复检。",
                                rem.get("post_check_detail") or "",
                            )

            # 2) 自动监听 knowledge_base/*.md 文件改动并热重载（无需手动敲重载命令）
            reloaded = kb.reload_if_changed()
            if reloaded:
                logger.info("SOP 知识库文件变动，已自动热重载 %d 篇手册", reloaded["count"])
                db.add_audit_log(
                    actor="system",
                    event_type="kb_auto_reloaded",
                    detail=f"检测到 knowledge_base/*.md 文件变化，自动热重载 {reloaded['count']} 篇 SOP：{', '.join(reloaded['files'])}",
                )

            # 3) 每 6 小时自动执行一次超期已闭环数据淘汰（TTL 生命周期治理）
            now = time.time()
            if now - last_prune_ts >= 6 * 3600:
                last_prune_ts = now
                pruned = db.prune_history(older_than_days=retention_days)
                if pruned["deleted_incidents"] or pruned["deleted_audit_logs"]:
                    logger.info(
                        "Retention TTL 自动清理超期数据（>%dd）: %s",
                        retention_days,
                        pruned,
                    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        worker = None
        if enable_reconciler:
            worker = threading.Thread(target=_reconciler_loop, name="opspilot-reconciler", daemon=True)
            worker.start()
            if active_cfg.feishu_app_enabled:
                feishu_ws.start()
        yield
        stop_event.set()
        feishu_ws.stop()

    application = FastAPI(
        title="OpsPilot AIOps API",
        description="企业级云原生智能告警降噪与 AI 自动排障平台后端 API（配合 Grafana 大盘与飞书/钉钉/企微双向 ChatOps 使用）",
        version="2.2.0",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    api_router = build_router(
        cfg=active_cfg,
        db=db,
        deduplicator=deduplicator,
        kb=kb,
        agent=agent,
        remediator=remediator,
        notifier=notifier,
        chatops_router=chatops_router,
    )
    application.include_router(api_router)

    @application.get("/", include_in_schema=False)
    def root_index():
        return {
            "service": "OpsPilot AIOps Backend",
            "version": "2.2.0",
            "grafana_dashboard": "http://<server-ip>:3000",
            "swagger_docs": "/docs",
            "health": "/health",
            "metrics": "/metrics",
            "chatops_endpoints": [
                "/api/v1/chatops/feishu",
                "/api/v1/chatops/dingtalk",
                "/api/v1/chatops/wecom",
                "/api/v1/chatops/command",
            ],
        }

    @application.get("/health")
    def health():
        return {
            "status": "ok",
            "service": "opspilot-backend",
            "llm_mode": active_cfg.effective_llm_mode,
            "llm_model": active_cfg.llm_model if active_cfg.effective_llm_mode == "llm" else "opspilot-deterministic-v1",
            "kb_docs": len(kb.list_documents()),
            "feishu_ws_enabled": active_cfg.feishu_app_enabled,
            "feishu_ws_started": feishu_ws.started,
            "feishu_chat_bound": bool(
                active_cfg.feishu_chat_id or db.get_state("feishu_default_chat_id")
            ),
        }

    @application.get("/metrics")
    def metrics():
        sync_metrics_from_store(db, kb, active_cfg)
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # 便于单元测试直接访问内部组件
    application.state.db = db
    application.state.kb = kb
    application.state.cfg = active_cfg
    application.state.remediator = remediator
    application.state.notifier = notifier
    application.state.feishu_ws = feishu_ws

    logger.info(
        "OpsPilot initialized (llm_mode=%s, kb_docs=%d, auto_l1=%s, feishu_ws=%s)",
        active_cfg.effective_llm_mode,
        len(kb.list_documents()),
        active_cfg.auto_remediate_l1,
        active_cfg.feishu_app_enabled,
    )
    return application


app = create_app()
