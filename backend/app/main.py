import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from app.agent.orchestrator import DiagnosticAgent
from app.agent.rag import SOPKnowledgeBase
from app.agent.tools import InvestigationToolset
from app.api.routes import build_diagnosis_pipeline, build_router
from app.config import Settings, settings
from app.core.deduplicator import AlertDeduplicator
from app.core.discovery import ServiceDiscovery
from app.core.docker_watcher import DockerWatcher, probe_endpoint
from app.core.metrics import sync_metrics_from_store
from app.db.database import Database
from app.models import AlertItem
from app.notify.notifier import Notifier
from app.remediation.executor import RemediationEngine

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
)
logger = logging.getLogger("opspilot")


def create_app(cfg: Settings | None = None, enable_reconciler: bool = True) -> FastAPI:
    active_cfg = cfg or settings

    db = Database(active_cfg.database_path)
    saved_auto = db.get_state("auto_remediate_enabled") or db.get_state("auto_execute_safe_actions")
    if saved_auto in ("true", "false"):
        active_cfg.auto_remediate_enabled = saved_auto == "true"

    kb = SOPKnowledgeBase(active_cfg.knowledge_base_dir)
    discovery = ServiceDiscovery(active_cfg, db)
    deduplicator = AlertDeduplicator(db=db, cfg=active_cfg, discovery=discovery)
    toolset = InvestigationToolset(cfg=active_cfg, kb=kb, discovery=discovery)
    agent = DiagnosticAgent(cfg=active_cfg, toolset=toolset)
    notifier = Notifier(cfg=active_cfg, db=db)
    docker_watcher = DockerWatcher(
        enable_log_watch=active_cfg.log_error_watch_enabled,
        log_error_threshold=active_cfg.log_error_storm_threshold,
        probe_grace_seconds=active_cfg.probe_grace_seconds,
        log_max_bytes=active_cfg.log_max_bytes_per_scan,
        exclude_regex=active_cfg.log_error_exclude_regex,
        registry=discovery,
    )
    remediator = RemediationEngine(db=db, cfg=active_cfg, notifier=notifier, discovery=discovery, watcher=docker_watcher)

    # 有界诊断线程池 + 事件级互斥锁（防雪崩与防重入）
    workers = max(1, int(active_cfg.diagnosis_workers))
    pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="opspilot-diag")
    locks_guard = threading.Lock()
    incident_locks: dict[str, threading.Lock] = {}

    def _incident_lock(incident_id: str) -> threading.Lock:
        with locks_guard:
            return incident_locks.setdefault(incident_id, threading.Lock())

    core_pipeline = build_diagnosis_pipeline(
        cfg=active_cfg, db=db, agent=agent, remediator=remediator, notifier=notifier
    )

    def run_diagnosis_pipeline(incident_id: str, force: bool = False) -> None:
        lock = _incident_lock(incident_id)
        if not lock.acquire(blocking=False):
            return
        try:
            core_pipeline(incident_id, force)
        finally:
            lock.release()

    def submit_diagnosis(incident_ids: list[str], force: bool = False) -> None:
        for inc_id in dict.fromkeys(x for x in incident_ids if x):
            try:
                pool.submit(run_diagnosis_pipeline, inc_id, force)
            except RuntimeError:
                logger.debug("线程池已关闭，忽略任务提交 %s", inc_id)

    def _reconcile_unsilenced_faults() -> list[str]:
        """对维护静默期间被抑制的告警做解除对账：若目标仍处于故障状态立即补报，避免解除静默后无人知晓。"""
        candidates = deduplicator.pop_unsilenced_replay_candidates()
        if not candidates:
            return []
        local_containers: set[str] = set()
        external_alerts: list[AlertItem] = []
        from urllib.parse import urlparse as _urlparse

        for ent in candidates:
            svc = str(ent.get("service") or "")
            cont = str(ent.get("container") or "")
            aname = str(ent.get("alertname") or "")
            if aname == "ContainerLogErrorStorm":
                continue  # 日志洪峰不跨静默窗口补报陈旧日志
            if cont and not discovery.is_external_service(svc):
                local_containers.add(cont)
            else:
                yml = discovery.get_yaml_entry(svc)
                purl = str(yml.get("probe_url") or "")
                if purl:
                    try:
                        parsed = _urlparse(purl)
                        scheme = (parsed.scheme or "http").lower()
                        res = probe_endpoint(
                            host=parsed.hostname or "",
                            port=int(parsed.port or (443 if scheme == "https" else 80)),
                            scheme=scheme,
                            path=parsed.path or "/",
                            timeout=2.0,
                        )
                        if not res.get("ok"):
                            external_alerts.append(AlertItem(**ent["alert"]))
                    except Exception:
                        external_alerts.append(AlertItem(**ent["alert"]))
        replayed: list[str] = []
        if local_containers:
            docker_watcher.reset_anomalies_for_containers(local_containers)
            fresh_alerts = docker_watcher.scan_once()
            if fresh_alerts:
                res = handle_alerts(fresh_alerts)
                replayed.extend(res.created_incidents)
        if external_alerts:
            res = handle_alerts(external_alerts)
            replayed.extend(res.created_incidents)
        if replayed:
            logger.info("维护静默解除对账：对仍未恢复的故障补建/触发事件 %s", replayed)
        return replayed

    def _send_recovery_quietly(inc_id: str, reason: str, source: str) -> None:
        inc = db.get_incident(inc_id)
        if not inc or inc.get("status") != "resolved":
            return
        # 仅对曾推送过高危告警的事件发送恢复通知；从未告警/已发 🟢 自愈报告的不重复打扰
        if inc.get("escalated_at") is None and source != "manual":
            return
        if db.is_silenced(inc["service"], inc.get("container") or ""):
            return
        notifier.send_recovery_notice(inc, reason=reason, recovery_source=source)

    def handle_alerts(alerts: list[AlertItem]) -> Any:
        res = deduplicator.process_alerts(alerts)
        submit_diagnosis(res.created_incidents + res.converged_incidents)
        for inc_id in res.resolved_incidents:
            inc = db.get_incident(inc_id)
            if inc and inc.get("escalated_at") is not None:
                try:
                    pool.submit(
                        _send_recovery_quietly,
                        inc_id,
                        "监控指标 / Docker 巡检确认全部关联告警已恢复正常。",
                        "监控自动恢复核销",
                    )
                except RuntimeError:
                    pass
        return res

    stop_event = threading.Event()

    def _background_controller_loop() -> None:
        interval = max(2, int(active_cfg.reconcile_interval_seconds))
        watch_interval = max(5, int(active_cfg.docker_watch_interval_seconds))
        retention_days = max(1, int(active_cfg.data_retention_days))
        last_watch_ts = 0.0
        last_prune_ts = time.time()
        logger.info(
            "企业级后台控制器已启动 (tick=%ds, docker_watch=%s/%ds, workers=%d)",
            interval, active_cfg.docker_watch_enabled, watch_interval, workers,
        )

        while not stop_event.wait(interval):
            now = time.time()
            try:
                # 1) 人工修复自动感知核销（对 escalated 事件做只读复检）
                verified = remediator.reconcile_manual_recovery()
                if verified:
                    logger.info("自动恢复核销器感知人工修复已生效并闭环事件: %s", verified)

                orphan_closed = remediator.reconcile_deleted_containers(min_quiet_seconds=20.0)
                if orphan_closed:
                    logger.info("已自动清理目标容器不存在的孤儿事件: %s", orphan_closed)

                _reconcile_unsilenced_faults()

                # 2) SOP 知识库热重载
                reloaded = kb.reload_if_changed()
                if reloaded:
                    logger.info("SOP 知识库自动热重载 %d 篇", reloaded["count"])
                    db.add_audit_log(
                        actor="system", event_type="kb_auto_reloaded",
                        detail=f"自动热重载 {reloaded['count']} 篇 SOP：{', '.join(reloaded['files'])}",
                    )

                # 3) 先同步服务目录与 Prometheus FileSD + 动态网络可达接入，再执行容器巡检
                if active_cfg.docker_watch_enabled and (now - last_watch_ts >= watch_interval):
                    last_watch_ts = now
                    try:
                        discovery.discover_and_sync(probe=False, attach_networks=True)
                    except Exception as exc:
                        logger.warning("服务发现与 FileSD 同步异常: %s", exc)
                    try:
                        watch_alerts = docker_watcher.scan_once()
                        if watch_alerts:
                            handle_alerts(watch_alerts)
                    except Exception as exc:
                        logger.warning("Docker 周期巡检异常: %s", exc)

                # 4) 每 6 小时淘汰超期已闭环历史数据
                if now - last_prune_ts >= 6 * 3600:
                    last_prune_ts = now
                    pruned = db.prune_history(older_than_days=retention_days)
                    if pruned["deleted_incidents"] or pruned["deleted_audit_logs"]:
                        logger.info("超期数据自动清理完成: %s", pruned)
            except Exception as exc:
                logger.warning("后台控制器本轮执行异常: %s", exc)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if enable_reconciler:
            # 启动初始化：立即生成 Prometheus FileSD 文件并接入业务网络
            try:
                discovery.discover_and_sync(probe=False, attach_networks=True)
            except Exception as exc:
                logger.warning("启动首次服务发现异常: %s", exc)

            # 1) 对上次进程退出时处于 executing 的自愈单立即做断点复检
            try:
                remediator.recover_interrupted_remediations()
            except Exception as exc:
                logger.warning("断点自愈复检异常: %s", exc)

            # 2) 重启恢复未闭环 open / diagnosing 事件 -> 统一归入有界线程池继续处理
            unfinished = db.list_unfinished_incidents()
            resume_ids: list[str] = []
            for u in unfinished:
                if u["status"] != "open":
                    db.update_incident(u["id"], status="open")
                resume_ids.append(u["id"])
            if resume_ids:
                logger.info("服务启动断点恢复：重新接管 %d 个未闭环事件 %s", len(resume_ids), resume_ids)
                submit_diagnosis(resume_ids)

            controller = threading.Thread(
                target=_background_controller_loop, name="opspilot-controller", daemon=True
            )
            controller.start()

            if active_cfg.docker_watch_enabled and active_cfg.docker_events_enabled:
                ev_thread = threading.Thread(
                    target=docker_watcher.run_event_stream,
                    args=(stop_event, handle_alerts),
                    name="opspilot-docker-events",
                    daemon=True,
                )
                ev_thread.start()
        yield
        stop_event.set()
        pool.shutdown(wait=False, cancel_futures=True)

    application = FastAPI(
        title="OpsPilot 企业级 AIOps 自愈与告警平台",
        description="零盲区监测感知 + AI 根因诊断 + 安全护栏内全自动自愈 + 高危故障精准单向告警（Grafana 双大盘可视化）",
        version="4.0.0",
        lifespan=lifespan,
    )

    api_router = build_router(
        cfg=active_cfg,
        db=db,
        deduplicator=deduplicator,
        kb=kb,
        agent=agent,
        remediator=remediator,
        notifier=notifier,
        discovery=discovery,
        handle_alerts=handle_alerts,
        run_diagnosis_pipeline=run_diagnosis_pipeline,
        submit_diagnosis=submit_diagnosis,
    )
    application.include_router(api_router)

    @application.get("/", include_in_schema=False)
    def root_index():
        return {
            "service": "OpsPilot Enterprise AIOps",
            "version": "4.0.0",
            "architecture": "zero-blindspot-detect -> ai-diagnose -> guarded-auto-heal | high-risk-webhook -> auto-recovery",
            "health": "/health",
            "services_check": "/api/v1/services",
            "incidents": "/api/v1/incidents",
            "silences": "/api/v1/silences",
            "metrics": "/metrics",
            "visualization": "Grafana 双大盘（AIOps 总览 + 云原生基础设施可观测）",
        }

    @application.get("/health")
    def health():
        return {
            "status": "ok",
            "service": "opspilot-backend",
            "version": "4.0.0",
            "llm_configured": bool(active_cfg.llm_api_key),
            "llm_model": active_cfg.llm_model,
            "auto_remediate_enabled": active_cfg.auto_remediate_enabled,
            "docker_watch_enabled": active_cfg.docker_watch_enabled,
            "docker_events_enabled": active_cfg.docker_events_enabled,
            "docker_event_stream_connected": docker_watcher.event_stream_connected,
            "feishu_webhook_configured": bool(active_cfg.feishu_webhook),
            "kb_docs": len(kb.list_documents()),
            "diagnosis_workers": workers,
        }

    @application.get("/metrics")
    def metrics():
        sync_metrics_from_store(db, kb, active_cfg)
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    application.state.db = db
    application.state.kb = kb
    application.state.cfg = active_cfg
    application.state.agent = agent
    application.state.toolset = toolset
    application.state.remediator = remediator
    application.state.notifier = notifier
    application.state.docker_watcher = docker_watcher
    application.state.discovery = discovery
    application.state.deduplicator = deduplicator
    application.state.executor_pool = pool
    application.state.run_diagnosis_pipeline = run_diagnosis_pipeline
    application.state.handle_alerts = handle_alerts
    application.state.reconcile_unsilenced_faults = _reconcile_unsilenced_faults

    logger.info(
        "OpsPilot v4.0 初始化完成 (llm_configured=%s, model=%s, auto_heal=%s, watch=%s, events=%s, feishu_webhook=%s)",
        bool(active_cfg.llm_api_key), active_cfg.llm_model, active_cfg.auto_remediate_enabled,
        active_cfg.docker_watch_enabled, active_cfg.docker_events_enabled,
        bool(active_cfg.feishu_webhook),
    )
    if not active_cfg.llm_api_key:
        logger.warning(
            "未配置 LLM_API_KEY：本系统仅使用大模型诊断（已移除本地规则引擎）；配置完成前故障事件将直接升级人工告警，不执行自动诊断与自愈。"
        )
    return application


app = create_app()
