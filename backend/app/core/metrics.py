from typing import Any

from prometheus_client import Counter, Gauge, Histogram

OPSPILOT_ALERTS_RECEIVED = Counter(
    "opspilot_alerts_received_total",
    "Total raw alerts received from Alertmanager webhooks, Docker events or Docker watcher",
    ["service", "severity", "dedup_action"],
)
OPSPILOT_INCIDENTS_CREATED = Counter(
    "opspilot_incidents_created_total",
    "Total converged incidents created",
    ["service", "severity"],
)
OPSPILOT_DIAGNOSIS_DURATION = Histogram(
    "opspilot_diagnosis_duration_seconds",
    "Duration of LLM root-cause diagnosis in seconds",
    buckets=(0.5, 2.0, 5.0, 15.0, 30.0, 60.0, 120.0),
)
OPSPILOT_REMEDIATIONS_TOTAL = Counter(
    "opspilot_remediations_total",
    "Total remediation actions attempted",
    ["action", "decision", "status"],
)
OPSPILOT_LLM_TOKENS_TOTAL = Counter(
    "opspilot_llm_tokens_total",
    "Total LLM tokens consumed",
    ["type"],
)
OPSPILOT_LLM_CALLS_TOTAL = Counter(
    "opspilot_llm_calls_total",
    "Total LLM invocation outcomes",
    ["status"],
)

OPSPILOT_NOISE_REDUCTION_RATIO = Gauge(
    "opspilot_noise_reduction_percent",
    "Current cumulative alert noise reduction percentage (0-100)",
)
OPSPILOT_AUTO_HEALING_RATE = Gauge(
    "opspilot_auto_healing_rate_percent",
    "AI auto-healing rate percent among auto-healed plus human-escalated incidents (0-100)",
)
OPSPILOT_MANAGED_SERVICES_GAUGE = Gauge(
    "opspilot_managed_services_count",
    "Number of managed business services discovered by OpsPilot",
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
    "Total duplicate, correlated or silenced alerts suppressed",
)
OPSPILOT_ACTIVE_INCIDENTS_GAUGE = Gauge(
    "opspilot_active_incidents_count",
    "Current number of active (non-resolved) incidents",
)
OPSPILOT_RESOLVED_INCIDENTS_GAUGE = Gauge(
    "opspilot_resolved_incidents_count",
    "Total resolved incidents",
)
OPSPILOT_ESCALATED_TOTAL_GAUGE = Gauge(
    "opspilot_escalated_incidents_total",
    "Total incidents escalated to human on-call (high-risk or failed auto-heal)",
)
OPSPILOT_ACTIVE_ESCALATED_GAUGE = Gauge(
    "opspilot_active_escalated_incidents_count",
    "Current number of unresolved escalated incidents awaiting human fix",
)
OPSPILOT_AUTO_REMEDIATED_GAUGE = Gauge(
    "opspilot_auto_remediated_count",
    "Total incidents automatically healed and closed by AI",
)
OPSPILOT_AVG_MTTR_SECONDS_GAUGE = Gauge(
    "opspilot_avg_mttr_seconds",
    "Average Mean Time To Recovery (MTTR) in seconds across resolved incidents",
)
OPSPILOT_AVG_MTTD_SECONDS_GAUGE = Gauge(
    "opspilot_avg_mttd_seconds",
    "Average Mean Time To Diagnose (MTTD) from alert receipt to diagnosis completion in seconds",
)
OPSPILOT_AVG_DIAGNOSIS_SECONDS_GAUGE = Gauge(
    "opspilot_avg_diagnosis_seconds",
    "Average AI root-cause reasoning latency in seconds",
)
OPSPILOT_KB_DOCS_GAUGE = Gauge(
    "opspilot_kb_documents_count",
    "Number of indexed SOP-as-Code Markdown documents",
)
OPSPILOT_AUTO_REMEDIATE_ENABLED = Gauge(
    "opspilot_auto_remediate_enabled",
    "Whether AI automatic self-healing is currently enabled (1=on, 0=off)",
)
OPSPILOT_ACTIVE_SILENCES_GAUGE = Gauge(
    "opspilot_active_silences_count",
    "Current number of active maintenance silence windows",
)
OPSPILOT_INCIDENTS_BY_STATUS = Gauge(
    "opspilot_incidents_by_status_count",
    "Low-cardinality count of incidents grouped by status and severity",
    ["status", "severity"],
)


def sync_metrics_from_store(db: Any, kb: Any, cfg: Any = None) -> None:
    stats = db.get_dashboard_stats()
    OPSPILOT_NOISE_REDUCTION_RATIO.set(stats["noise_reduction_rate"])
    OPSPILOT_AUTO_HEALING_RATE.set(stats["auto_healing_rate"])
    managed_raw = db.get_state("managed_services_count")
    OPSPILOT_MANAGED_SERVICES_GAUGE.set(int(managed_raw) if managed_raw and managed_raw.isdigit() else 0)
    OPSPILOT_FIRING_ALERTS_GAUGE.set(stats["total_firing_alerts"])
    OPSPILOT_INCIDENTS_TOTAL_GAUGE.set(stats["total_incidents"])
    OPSPILOT_SUPPRESSED_ALERTS_GAUGE.set(stats["suppressed_alerts"])
    OPSPILOT_ACTIVE_INCIDENTS_GAUGE.set(stats["active_incidents"])
    OPSPILOT_RESOLVED_INCIDENTS_GAUGE.set(stats["resolved_incidents"])
    OPSPILOT_ESCALATED_TOTAL_GAUGE.set(stats["escalated_total"])
    OPSPILOT_ACTIVE_ESCALATED_GAUGE.set(stats["active_escalated_incidents"])
    OPSPILOT_AUTO_REMEDIATED_GAUGE.set(stats["auto_remediated_count"])
    OPSPILOT_AVG_MTTR_SECONDS_GAUGE.set(
        stats["avg_mttr_seconds"] if stats["avg_mttr_seconds"] is not None else 0.0
    )
    OPSPILOT_AVG_MTTD_SECONDS_GAUGE.set(
        stats["avg_mttd_seconds"] if stats["avg_mttd_seconds"] is not None else 0.0
    )
    OPSPILOT_KB_DOCS_GAUGE.set(len(kb.list_documents()))
    OPSPILOT_ACTIVE_SILENCES_GAUGE.set(len(db.list_silences(active_only=True, limit=1000)))
    if cfg is not None:
        OPSPILOT_AUTO_REMEDIATE_ENABLED.set(1.0 if cfg.auto_remediate_enabled else 0.0)

    OPSPILOT_INCIDENTS_BY_STATUS.clear()
    for (st, sev), cnt in (stats.get("status_severity_counts") or {}).items():
        OPSPILOT_INCIDENTS_BY_STATUS.labels(status=st, severity=sev).set(cnt)
