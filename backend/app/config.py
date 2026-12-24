import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _env_str(key: str, default: str = "") -> str:
    val = os.getenv(key)
    if val is None:
        return default
    cleaned = val.strip()
    return cleaned if cleaned else default


def _env_int(key: str, default: int) -> int:
    val = os.getenv(key)
    if val is None or not val.strip():
        return default
    return int(val.strip())


def _env_float(key: str, default: float) -> float:
    val = os.getenv(key)
    if val is None or not val.strip():
        return default
    return float(val.strip())


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _env_bool(key: str, default: bool, legacy_key: str = "") -> bool:
    val = os.getenv(key)
    if val is not None and val.strip():
        return _parse_bool(val, default)
    if legacy_key:
        legacy = os.getenv(legacy_key)
        if legacy is not None and legacy.strip():
            return _parse_bool(legacy, default)
    return default


def _parse_csv(value: str | None) -> list[str]:
    if not value or not value.strip():
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass
class Settings:
    # 1) 大模型诊断（仅使用接入的大模型，支持 JSON 强约束与指数退避重试；无本地规则降级）
    llm_api_key: str = field(default_factory=lambda: _env_str("LLM_API_KEY", ""))
    llm_base_url: str = field(
        default_factory=lambda: _env_str("LLM_BASE_URL", "https://api.deepseek.com/v1")
    )
    llm_model: str = field(default_factory=lambda: _env_str("LLM_MODEL", "deepseek-chat"))
    llm_timeout_seconds: int = field(default_factory=lambda: _env_int("LLM_TIMEOUT_SECONDS", 45))
    llm_temperature: float = field(default_factory=lambda: _env_float("LLM_TEMPERATURE", 0.2))
    llm_max_retries: int = field(default_factory=lambda: _env_int("LLM_MAX_RETRIES", 1))
    llm_tool_rounds: int = field(default_factory=lambda: _env_int("LLM_TOOL_ROUNDS", 1))
    llm_disable_thinking: bool = field(default_factory=lambda: _env_bool("LLM_DISABLE_THINKING", False))

    # 2) 二分自愈护栏（可控自动修复 vs 高危/失败告警）
    auto_remediate_enabled: bool = field(
        default_factory=lambda: _env_bool("AUTO_REMEDIATE_ENABLED", True, "AUTO_EXECUTE_SAFE_ACTIONS")
    )
    ai_confidence_threshold: float = field(
        default_factory=lambda: _env_float("AI_CONFIDENCE_THRESHOLD", 0.75)
    )
    remediation_cooldown_seconds: int = field(
        default_factory=lambda: _env_int("REMEDIATION_COOLDOWN_SECONDS", 300)
    )
    remediation_max_per_hour: int = field(
        default_factory=lambda: _env_int("REMEDIATION_MAX_PER_HOUR", 3)
    )
    disk_cleanup_cooldown_seconds: int = field(
        default_factory=lambda: _env_int("DISK_CLEANUP_COOLDOWN_SECONDS", 600)
    )
    disk_usage_threshold_percent: float = field(
        default_factory=lambda: _env_float("HOST_DISK_ALERT_THRESHOLD", 85.0)
    )
    post_check_delay_seconds: int = field(
        default_factory=lambda: _env_int("POST_CHECK_DELAY_SECONDS", 10)
    )
    post_check_retries: int = field(default_factory=lambda: _env_int("POST_CHECK_RETRIES", 2))
    diagnosis_workers: int = field(default_factory=lambda: _env_int("DIAGNOSIS_WORKERS", 4))

    # 3) 双引擎监测（Docker Events + 轮询探活 + 增量日志 + Prometheus FileSD）
    alert_correlation_window_seconds: int = field(
        default_factory=lambda: _env_int("ALERT_CORRELATION_WINDOW_SECONDS", 120)
    )
    docker_watch_enabled: bool = field(default_factory=lambda: _env_bool("DOCKER_WATCH_ENABLED", True))
    docker_watch_interval_seconds: int = field(
        default_factory=lambda: _env_int("DOCKER_WATCH_INTERVAL_SECONDS", 15)
    )
    docker_events_enabled: bool = field(default_factory=lambda: _env_bool("DOCKER_EVENTS_ENABLED", True))
    docker_auto_join_networks: bool = field(
        default_factory=lambda: _env_bool("DOCKER_AUTO_JOIN_NETWORKS", True)
    )
    log_error_watch_enabled: bool = field(
        default_factory=lambda: _env_bool("LOG_ERROR_WATCH_ENABLED", True)
    )
    log_error_storm_threshold: int = field(
        default_factory=lambda: _env_int("LOG_ERROR_STORM_THRESHOLD", 5)
    )
    log_max_bytes_per_scan: int = field(
        default_factory=lambda: _env_int("LOG_MAX_BYTES_PER_SCAN", 262144)
    )
    log_error_exclude_regex: str = field(default_factory=lambda: _env_str("LOG_ERROR_EXCLUDE_REGEX", ""))
    probe_grace_seconds: int = field(default_factory=lambda: _env_int("PROBE_GRACE_SECONDS", 20))
    blackbox_container_name: str = field(
        default_factory=lambda: _env_str("BLACKBOX_CONTAINER_NAME", "opspilot-blackbox")
    )
    reconcile_interval_seconds: int = field(
        default_factory=lambda: _env_int("RECONCILE_INTERVAL_SECONDS", 5)
    )
    data_retention_days: int = field(default_factory=lambda: _env_int("DATA_RETENTION_DAYS", 30))
    prometheus_url: str = field(
        default_factory=lambda: _env_str("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
    )
    targets_dir: Path = field(
        default_factory=lambda: Path(_env_str("PROMETHEUS_TARGETS_DIR", "./deploy/prometheus/targets"))
    )
    services_config_file: Path = field(
        default_factory=lambda: Path(_env_str("SERVICES_CONFIG_FILE", "./config/services.yaml"))
    )

    # 4) 纯单向通知中心（统一一个飞书群 Webhook + 极简钉钉/企微出站兼容）
    feishu_webhook: str = field(default_factory=lambda: _env_str("FEISHU_WEBHOOK", ""))
    feishu_webhook_secret: str = field(default_factory=lambda: _env_str("FEISHU_WEBHOOK_SECRET", ""))
    feishu_alert_at_all: bool = field(default_factory=lambda: _env_bool("FEISHU_ALERT_AT_ALL", True))
    feishu_oncall_open_ids: list[str] = field(
        default_factory=lambda: _parse_csv(os.getenv("FEISHU_ONCALL_OPEN_IDS"))
    )
    dingtalk_webhook: str = field(default_factory=lambda: _env_str("DINGTALK_WEBHOOK", ""))
    dingtalk_secret: str = field(default_factory=lambda: _env_str("DINGTALK_SECRET", ""))
    wecom_webhook: str = field(default_factory=lambda: _env_str("WECOM_WEBHOOK", ""))
    generic_webhook: str = field(default_factory=lambda: _env_str("GENERIC_WEBHOOK", ""))

    # 5) 接口安全与路径
    api_admin_token: str = field(default_factory=lambda: _env_str("API_ADMIN_TOKEN", ""))
    database_path: Path = field(
        default_factory=lambda: Path(_env_str("DATABASE_PATH", "./data/opspilot.db"))
    )
    knowledge_base_dir: Path = field(
        default_factory=lambda: Path(_env_str("KNOWLEDGE_BASE_DIR", "../knowledge_base"))
    )

settings = Settings()
