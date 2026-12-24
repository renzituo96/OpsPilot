import hashlib
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from app.config import Settings
from app.core.metrics import (
    OPSPILOT_ALERTS_RECEIVED,
    OPSPILOT_INCIDENTS_CREATED,
    OPSPILOT_NOISE_REDUCTION_RATIO,
)
from app.db.database import Database
from app.models import AlertItem

SEVERITY_RANK = {"info": 1, "warning": 2, "critical": 3}


@dataclass
class AlertProcessResult:
    received: int
    created_incidents: list[str] = field(default_factory=list)
    converged_incidents: list[str] = field(default_factory=list)
    resolved_incidents: list[str] = field(default_factory=list)
    silenced_count: int = 0


def normalize_service_and_container(labels: dict[str, str]) -> tuple[str, str, str]:
    alertname = labels.get("alertname", "UnnamedAlert")
    category = labels.get("category", "")
    raw_service = str(labels.get("service") or "").strip()
    raw_container = str(labels.get("container") or labels.get("name") or "").strip()

    # 外部 HTTP 服务（services.yaml 纯 URL 条目经 FileSD/Blackbox 上报）：保持 container 为空，避免被当作本机同名容器取证
    is_external = str(labels.get("external") or "").strip().lower() in ("1", "true", "yes") or str(labels.get("image") or "") == "external-url"
    if is_external:
        return raw_service or raw_container or "unknown-external", "", alertname

    is_host = (
        alertname.startswith("Host")
        or category in ("disk", "host_cpu", "host_mem")
        or (raw_service in ("cloud-host", "host", "docker-host") and not raw_container)
    )
    if is_host:
        service = raw_service or "cloud-host"
        container = ""
    else:
        service = raw_service or raw_container or str(labels.get("job") or "unknown-service")
        container = raw_container or service
    return service, container, alertname


def compute_fingerprint(alert: AlertItem) -> str:
    """统一语义指纹：忽略上游告警源随机 fingerprint，确保 Docker 监测与 Alertmanager 同源同构。"""
    service, container, alertname = normalize_service_and_container(alert.labels)
    key = f"{alertname}|{service}|{container}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]


def infer_category(alertname: str, labels: dict[str, str]) -> str:
    if labels.get("category"):
        cat = labels["category"]
        if cat == "http_5xx" and alertname == "ContainerLogErrorStorm":
            return "log_error"
        return cat
    low = alertname.lower()
    if "logerror" in low or "log_storm" in low or "logstorm" in low:
        return "log_error"
    if "down" in low or "unreachable" in low or "unhealthy" in low or "crash" in low or "probe" in low:
        return "availability"
    if "oom" in low or "mem" in low:
        return "memory"
    if "cpu" in low:
        return "cpu"
    if "5xx" in low:
        return "http_5xx"
    if "error" in low:
        return "log_error"
    if "latency" in low or "slow" in low:
        return "latency"
    if "disk" in low or "space" in low:
        return "disk"
    return "general"


class AlertDeduplicator:
    """企业级告警收敛：维护窗口静默抑制 + 统一指纹去重 + 同服务/容器窗口关联 + 恢复收敛闭环。"""

    def __init__(self, db: Database, cfg: Settings, discovery: object | None = None):
        self.db = db
        self.cfg = cfg
        self.discovery = discovery
        # 进程级收敛互斥锁：消除多 Webhook 线程/巡检线程并发时的“检查后插入”竞态与计数丢失
        self._process_lock = threading.RLock()
        # 记录被维护静默抑制的活跃告警，供静默解除后由后台控制器核对仍未恢复并补报
        self._silenced_pending: dict[str, dict[str, Any]] = {}

    def process_alerts(self, alerts: list[AlertItem]) -> AlertProcessResult:
        with self._process_lock:
            now = time.time()
            created: list[str] = []
            converged: list[str] = []
            resolved: list[str] = []
            silenced_count = 0

            for alert in alerts:
                if self.discovery is not None and hasattr(self.discovery, "enrich_alert_labels"):
                    labels = self.discovery.enrich_alert_labels(dict(alert.labels))
                else:
                    labels = dict(alert.labels)
                annotations = alert.annotations
                service, container, alertname = normalize_service_and_container(labels)
                fp = compute_fingerprint(alert)
                severity = str(labels.get("severity", "warning")).lower()
                if severity not in SEVERITY_RANK:
                    severity = "warning"
                category = infer_category(alertname, labels)
                summary = annotations.get("summary") or f"{service} 触发告警 {alertname}"
                description = annotations.get("description") or summary
                status = str(alert.status or "firing").lower()

                # 1) 恢复信号优先处理（即使处于静默窗口也允许恢复闭环）
                if status == "resolved":
                    for skey in list(self._silenced_pending.keys()):
                        ent = self._silenced_pending.get(skey) or {}
                        if ent.get("service") == service and (not container or ent.get("container") in (container, service)) and ent.get("alertname") == alertname:
                            self._silenced_pending.pop(skey, None)
                    inc_id = self._handle_resolved(
                        fp=fp, alertname=alertname, service=service, container=container,
                        severity=severity, summary=summary, description=description,
                        labels=labels, now=now,
                    )
                    if inc_id and inc_id not in resolved:
                        resolved.append(inc_id)
                    continue

                # 2) 发布维护窗口静默检查：抑制新建事件与告警打扰（不触发 AI 与自愈）
                silence = self.db.is_silenced(service, container)
                if silence is not None:
                    skey = f"{service}|{container}|{alertname}"
                    self._silenced_pending[skey] = {
                        "key": skey,
                        "service": service,
                        "container": container,
                        "alertname": alertname,
                        "alert": alert.model_dump(),
                        "labels": labels,
                        "last_ts": now,
                    }
                    silenced_count += 1
                    self.db.insert_raw_alert(
                        {
                            "incident_id": "",
                            "fingerprint": fp,
                            "alertname": alertname,
                            "service": service,
                            "severity": severity,
                            "status": "firing",
                            "summary": summary,
                            "description": description,
                            "labels": labels,
                            "dedup_action": "silenced",
                            "received_at": now,
                        }
                    )
                    OPSPILOT_ALERTS_RECEIVED.labels(
                        service=service, severity=severity, dedup_action="silenced"
                    ).inc()
                    continue

                # 3) 指纹精确去重 -> 同服务+容器时间窗关联收敛
                existing = self.db.find_active_incident_by_fingerprint(fp)
                dedup_action = "deduplicated"
                if existing is None and not container:
                    existing = self.db.find_active_incident_for_service(
                        service, now - self.cfg.alert_correlation_window_seconds, ""
                    )
                    dedup_action = "correlated"
                elif existing is None and container:
                    existing = self.db.find_active_incident_for_service(
                        service, now - self.cfg.alert_correlation_window_seconds, container
                    )
                    dedup_action = "correlated"

                owner = str(labels.get("owner") or "")
                tier = str(labels.get("tier") or "")

                if existing is not None:
                    inc_id = existing["id"]
                    alert_names = list(existing["alert_names"])
                    is_new_type = alertname not in alert_names
                    if is_new_type:
                        alert_names.append(alertname)
                    fingerprints = list(existing["fingerprints"])
                    if fp not in fingerprints:
                        fingerprints.append(fp)
                    res_fps = [x for x in existing["resolved_fingerprints"] if x != fp]

                    new_severity = existing["severity"]
                    if SEVERITY_RANK.get(severity, 2) > SEVERITY_RANK.get(new_severity, 2):
                        new_severity = severity
                    new_category = (
                        existing["category"]
                        if existing["category"] == category or existing["category"] == "multi"
                        else "multi"
                    )
                    # 若原因为 log_error 后叠加真实可用性/http_5xx 异常，升级类别
                    if existing["category"] == "log_error" and category in ("availability", "http_5xx", "memory"):
                        new_category = category
                    new_title = (
                        f"[{service}] 复合故障告警（已收敛 {len(alert_names)} 类异常）"
                        if len(alert_names) > 1
                        else existing["title"]
                    )
                    # 已升级人工或正在自愈的事件保持原状态，绝不因新告警退回到 open 重复触发 AI
                    cur_status = existing["status"]
                    fields: dict = {
                        "raw_alert_count": existing["raw_alert_count"] + 1,
                        "alert_names": alert_names,
                        "fingerprints": fingerprints,
                        "resolved_fingerprints": res_fps,
                        "severity": new_severity,
                        "category": new_category,
                        "title": new_title,
                        "last_alert_at": now,
                        "updated_at": now,
                    }
                    if owner and not existing.get("owner"):
                        fields["owner"] = owner
                    if tier and not existing.get("tier"):
                        fields["tier"] = tier
                    if labels.get("image") and not existing.get("image"):
                        fields["image"] = str(labels["image"])

                    # P3 关注提醒若后续升级为严重业务可用性信号（critical 5xx/宕机/OOM 等），重新触发诊断并升级通知，绝不吞告警
                    reactivated_for_upgrade = False
                    if (
                        cur_status == "escalated"
                        and severity == "critical"
                        and category in ("availability", "http_5xx", "memory")
                        and (
                            existing.get("alert_level") == "P3"
                            or (
                                is_new_type
                                and (now - float(existing.get("diagnosed_at") or existing.get("created_at") or 0)) >= 10.0
                            )
                        )
                    ):
                        fields["status"] = "open"
                        reactivated_for_upgrade = True

                    self.db.update_incident(inc_id, **fields)
                    if reactivated_for_upgrade:
                        self.db.add_audit_log(
                            actor="system",
                            event_type="attention_escalated",
                            incident_id=inc_id,
                            detail=f"关注级苗头（P3）出现严重故障信号 {alertname}，自动升级重新诊断",
                        )

                    self.db.insert_raw_alert(
                        {
                            "incident_id": inc_id,
                            "fingerprint": fp,
                            "alertname": alertname,
                            "service": service,
                            "severity": severity,
                            "status": "firing",
                            "summary": summary,
                            "description": description,
                            "labels": labels,
                            "dedup_action": dedup_action,
                            "received_at": now,
                        }
                    )
                    OPSPILOT_ALERTS_RECEIVED.labels(
                        service=service, severity=severity, dedup_action=dedup_action
                    ).inc()

                    if dedup_action == "correlated" and is_new_type:
                        self.db.add_audit_log(
                            actor="system",
                            event_type="alert_converged",
                            incident_id=inc_id,
                            detail=f"新增关联告警 {alertname} 已收敛至事件 {inc_id}（当前状态 {cur_status}）",
                        )
                    # 仅尚未进入诊断流程的 open 事件可补充触发；escalated/remediating 事件不重复打扰
                    if (cur_status == "open" or reactivated_for_upgrade) and inc_id not in converged and inc_id not in created:
                        converged.append(inc_id)
                else:
                    # 已正常投递的告警清理对应的静默待补报缓存，防止解除静默时重复回放
                    self._silenced_pending.pop(f"{service}|{container}|{alertname}", None)
                    inc_id = f"INC-{time.strftime('%m%d%H%M')}-{uuid.uuid4().hex[:4].upper()}"
                    self.db.create_incident(
                        {
                            "id": inc_id,
                            "service": service,
                            "container": container,
                            "image": str(labels.get("image") or ""),
                            "title": summary,
                            "severity": severity,
                            "category": category,
                            "status": "open",
                            "owner": owner,
                            "tier": tier,
                            "raw_alert_count": 1,
                            "alert_names": [alertname],
                            "fingerprints": [fp],
                            "resolved_fingerprints": [],
                            "created_at": now,
                            "updated_at": now,
                            "last_alert_at": now,
                        }
                    )
                    self.db.insert_raw_alert(
                        {
                            "incident_id": inc_id,
                            "fingerprint": fp,
                            "alertname": alertname,
                            "service": service,
                            "severity": severity,
                            "status": "firing",
                            "summary": summary,
                            "description": description,
                            "labels": labels,
                            "dedup_action": "created_incident",
                            "received_at": now,
                        }
                    )
                    self.db.add_audit_log(
                        actor="system",
                        event_type="incident_created",
                        incident_id=inc_id,
                        detail=f"新建故障事件 {inc_id}：[{severity.upper()}] {summary}",
                    )
                    OPSPILOT_ALERTS_RECEIVED.labels(
                        service=service, severity=severity, dedup_action="created_incident"
                    ).inc()
                    OPSPILOT_INCIDENTS_CREATED.labels(service=service, severity=severity).inc()
                    created.append(inc_id)

            stats = self.db.get_dashboard_stats()
            OPSPILOT_NOISE_REDUCTION_RATIO.set(stats["noise_reduction_rate"])

            return AlertProcessResult(
                received=len(alerts),
                created_incidents=created,
                converged_incidents=converged,
                resolved_incidents=resolved,
                silenced_count=silenced_count,
            )


    def pop_unsilenced_replay_candidates(self) -> list[dict[str, Any]]:
        """取出已经不再处于静默窗口内的被抑制告警（并清除缓存，由调用方确认实时仍故障后再回放投递）。"""
        out: list[dict[str, Any]] = []
        with self._process_lock:
            now = time.time()
            for skey, ent in list(self._silenced_pending.items()):
                # 超过 6 小时的陈旧抑制记录自动淘汰
                if now - float(ent.get("last_ts") or 0) > 6 * 3600:
                    self._silenced_pending.pop(skey, None)
                    continue
                service = str(ent.get("service") or "")
                container = str(ent.get("container") or "")
                if self.db.is_silenced(service, container) is None:
                    out.append(self._silenced_pending.pop(skey))
            return out

    def _handle_resolved(
        self,
        *,
        fp: str,
        alertname: str,
        service: str,
        container: str,
        severity: str,
        summary: str,
        description: str,
        labels: dict[str, str],
        now: float,
    ) -> str | None:
        existing = self.db.find_active_incident_by_fingerprint(fp)
        if existing is None:
            existing = self.db.find_active_incident_for_service(service, 0.0, container)
        if existing is None:
            return None

        inc_id = existing["id"]
        self.db.insert_raw_alert(
            {
                "incident_id": inc_id,
                "fingerprint": fp,
                "alertname": alertname,
                "service": service,
                "severity": severity,
                "status": "resolved",
                "summary": summary,
                "description": description,
                "labels": labels,
                "dedup_action": "resolved_signal",
                "received_at": now,
            }
        )
        OPSPILOT_ALERTS_RECEIVED.labels(
            service=service, severity=severity, dedup_action="resolved_signal"
        ).inc()

        res_fps = list(existing["resolved_fingerprints"])
        if fp not in res_fps:
            res_fps.append(fp)

        all_resolved = all(x in res_fps for x in existing["fingerprints"])
        # remediating 状态由自愈执行器独占闭环（其正在做真实复检），外部 resolved 仅记录指纹不抢跑关单
        if all_resolved and existing["status"] != "remediating":
            _, _, just_closed = self.db.resolve_incident(
                inc_id,
                operator="monitor-resolved",
                comment=f"全部关联告警信号均已恢复（{summary}）",
                source="monitor-recovery",
            )
            return inc_id if just_closed else None

        self.db.update_incident(inc_id, resolved_fingerprints=res_fps, updated_at=now)
        return None
