from typing import Any

from prometheus_client import Counter, Gauge, Histogram

OPSPILOT_ALERTS_RECEIVED = Counter(
    "opspilot_alerts_received_total",
    "Total raw alerts received from Alertmanager webhooks",
    ["service", "severity", "dedup_action"],
)
OPSPILOT_INCIDENTS_CREATED = Counter(
    "opspilot_incidents_created_total",
    "Total converged incidents created",
    ["service", "severity"],
)
OPSPILOT_DIAGNOSIS_DURATION = Histogram(
    "opspilot_diagnosis_duration_seconds",
    "Duration of AI root-cause diagnosis in seconds",
    ["engine_mode"],
    buckets=(0.5, 2.0, 5.0, 15.0, 30.0, 60.0, 120.0),
)
OPSPILOT_REMEDIATIONS_TOTAL = Counter(
    "opspilot_remediations_total",
    "Total remediation actions attempted",
    ["action", "risk_level", "status"],
)

# --- 面向 Grafana 大盘的实时持久化状态指标（每次 /metrics 从 SQLite 精确同步） ---
OPSPILOT_NOISE_REDUCTION_RATIO = Gauge(
    "opspilot_noise_reduction_percent",
    "Current cumulative alert noise reduction percentage (0-100)",
)
OPSPILOT_FIRING_ALERTS_GAUGE = Gauge(
    "opspilot_firing_alerts_count",
    "Total firing raw alerts ingested (persisted in SQLite)",
)
OPSPILOT_INCIDENTS_TOTAL_GAUGE = Gauge(
    "opspilot_incidents_count",
    "Total converged incidents created (persisted in SQLite)",
)
OPSPILOT_SUPPRESSED_ALERTS_GAUGE = Gauge(
    "opspilot_suppressed_alerts_count",
    "Total noisy/duplicate/correlated alerts suppressed",
)
OPSPILOT_ACTIVE_INCIDENTS_GAUGE = Gauge(
    "opspilot_active_incidents_count",
    "Current number of active (non-resolved) incidents",
)
OPSPILOT_RESOLVED_INCIDENTS_GAUGE = Gauge(
    "opspilot_resolved_incidents_count",
    "Total resolved incidents",
)
OPSPILOT_PENDING_APPROVALS_GAUGE = Gauge(
    "opspilot_pending_approvals_count",
    "Current number of remediation proposals awaiting human approval",
)
OPSPILOT_AUTO_REMEDIATED_GAUGE = Gauge(
    "opspilot_auto_remediated_count",
    "Total succeeded L1 automatic remediations",
)
OPSPILOT_MANUAL_REMEDIATED_GAUGE = Gauge(
    "opspilot_manual_remediated_count",
    "Total succeeded human-approved remediations",
)
OPSPILOT_AVG_MTTR_SECONDS_GAUGE = Gauge(
    "opspilot_avg_mttr_seconds",
    "Average Mean Time To Recovery (MTTR) in seconds across resolved incidents",
)
OPSPILOT_AVG_DIAGNOSIS_SECONDS_GAUGE = Gauge(
    "opspilot_avg_diagnosis_seconds",
    "Average AI root-cause diagnosis latency in seconds",
)
OPSPILOT_KB_DOCS_GAUGE = Gauge(
    "opspilot_kb_documents_count",
    "Number of indexed SOP-as-Code Markdown documents",
)
OPSPILOT_AUTO_REMEDIATE_ENABLED = Gauge(
    "opspilot_auto_remediate_enabled",
    "Whether L1 automatic container remediation is currently enabled (1=on, 0=off)",
)
OPSPILOT_RECENT_INCIDENT_INFO = Gauge(
    "opspilot_recent_incident_info",
    "Recent converged incidents with AI root cause and remediation metadata for Grafana table",
    [
        "incident_id",
        "target_service",
        "severity",
        "status",
        "raw_alerts",
        "action",
        "risk_level",
        "proposal_id",
        "summary",
    ],
)


def _clean_label(value: Any, max_len: int = 100) -> str:
    txt = str(value or "-").replace("\n", " ").replace("\r", " ").strip()
    if len(txt) > max_len:
        return txt[: max_len - 1] + "…"
    return txt or "-"


def sync_metrics_from_store(db: Any, kb: Any, cfg: Any = None) -> None:
    """将 SQLite 持久化统计与最新事件摘要同步到 Prometheus Gauge，保证 Grafana 重启不丢数。"""
    stats = db.get_dashboard_stats()
    OPSPILOT_NOISE_REDUCTION_RATIO.set(stats["noise_reduction_rate"])
    OPSPILOT_FIRING_ALERTS_GAUGE.set(stats["total_firing_alerts"])
    OPSPILOT_INCIDENTS_TOTAL_GAUGE.set(stats["total_incidents"])
    OPSPILOT_SUPPRESSED_ALERTS_GAUGE.set(stats["suppressed_alerts"])
    OPSPILOT_ACTIVE_INCIDENTS_GAUGE.set(stats["active_incidents"])
    OPSPILOT_RESOLVED_INCIDENTS_GAUGE.set(stats["resolved_incidents"])
    OPSPILOT_PENDING_APPROVALS_GAUGE.set(stats["pending_approvals"])
    OPSPILOT_AUTO_REMEDIATED_GAUGE.set(stats["auto_remediated_count"])
    OPSPILOT_MANUAL_REMEDIATED_GAUGE.set(stats["manual_remediated_count"])
    OPSPILOT_AVG_MTTR_SECONDS_GAUGE.set(
        stats["avg_mttr_seconds"] if stats["avg_mttr_seconds"] is not None else 0.0
    )
    OPSPILOT_AVG_DIAGNOSIS_SECONDS_GAUGE.set(round((stats["avg_diagnosis_ms"] or 0.0) / 1000.0, 2))
    OPSPILOT_KB_DOCS_GAUGE.set(len(kb.list_documents()))
    if cfg is not None:
        OPSPILOT_AUTO_REMEDIATE_ENABLED.set(1.0 if cfg.auto_remediate_l1 else 0.0)

    OPSPILOT_RECENT_INCIDENT_INFO.clear()
    for inc in db.list_incidents(limit=15):
        rems = db.list_remediations(incident_id=inc["id"], limit=1)
        latest_rem = rems[0] if rems else {}
        diag = inc.get("diagnosis") or {}
        summary = diag.get("summary") or inc.get("title") or "-"
        OPSPILOT_RECENT_INCIDENT_INFO.labels(
            incident_id=_clean_label(inc["id"], 32),
            target_service=_clean_label(inc["service"], 32),
            severity=_clean_label(inc["severity"], 16),
            status=_clean_label(inc["status"], 24),
            raw_alerts=str(inc.get("raw_alert_count", 1)),
            action=_clean_label(latest_rem.get("action") or diag.get("recommended_action") or "-", 32),
            risk_level=_clean_label(latest_rem.get("risk_level") or diag.get("risk_level") or "-", 8),
            proposal_id=_clean_label(latest_rem.get("id") or "-", 32),
            summary=_clean_label(summary, 90),
        ).set(float(inc.get("created_at", 1)))
