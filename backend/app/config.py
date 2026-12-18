import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if not value:
        return list(default)
    items = [item.strip() for item in value.split(",") if item.strip()]
    return items or list(default)


@dataclass
class Settings:
    # LLM 配置
    llm_mode: str = field(default_factory=lambda: os.getenv("LLM_MODE", "mock").strip().lower())
    llm_api_key: str = field(default_factory=lambda: os.getenv("LLM_API_KEY", "").strip())
    llm_base_url: str = field(
        default_factory=lambda: os.getenv("LLM_BASE_URL", "https://api.deepseek.com/v1").strip()
    )
    llm_model: str = field(default_factory=lambda: os.getenv("LLM_MODEL", "deepseek-chat").strip())
    llm_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("LLM_TIMEOUT_SECONDS", "45"))
    )
    llm_temperature: float = field(
        default_factory=lambda: float(os.getenv("LLM_TEMPERATURE", "0.2"))
    )

    # 告警收敛降噪参数
    alert_correlation_window_seconds: int = field(
        default_factory=lambda: int(os.getenv("ALERT_CORRELATION_WINDOW_SECONDS", "120"))
    )
    alert_dedup_cooldown_seconds: int = field(
        default_factory=lambda: int(os.getenv("ALERT_DEDUP_COOLDOWN_SECONDS", "60"))
    )

    # 三级安全风控与 AI 自动自愈护栏（默认开启白名单自愈，受容器白名单 + 冷却期 + 每小时熔断保护）
    auto_remediate_l1: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("AUTO_REMEDIATE_L1"), True)
    )
    l1_auto_actions: list[str] = field(
        default_factory=lambda: _parse_csv(
            os.getenv("L1_AUTO_ACTIONS"),
            ["clean_temp_logs", "reset_demo_chaos", "restart_container"],
        )
    )
    remediation_cooldown_seconds: int = field(
        default_factory=lambda: int(os.getenv("REMEDIATION_COOLDOWN_SECONDS", "300"))
    )
    remediation_max_per_hour: int = field(
        default_factory=lambda: int(os.getenv("REMEDIATION_MAX_PER_HOUR", "3"))
    )
    post_check_delay_seconds: int = field(
        default_factory=lambda: int(os.getenv("POST_CHECK_DELAY_SECONDS", "8"))
    )
    reconcile_interval_seconds: int = field(
        default_factory=lambda: int(os.getenv("RECONCILE_INTERVAL_SECONDS", "5"))
    )
    data_retention_days: int = field(
        default_factory=lambda: int(os.getenv("DATA_RETENTION_DAYS", "30"))
    )

    # ChatOps 双向通知与入站指令安全校验
    chatops_provider: str = field(
        default_factory=lambda: os.getenv("CHATOPS_PROVIDER", "none").strip().lower()
    )
    chatops_webhook_url: str = field(
        default_factory=lambda: os.getenv("CHATOPS_WEBHOOK_URL", "").strip()
    )
    chatops_verify_token: str = field(
        default_factory=lambda: os.getenv("CHATOPS_VERIFY_TOKEN", "").strip()
    )
    chatops_sign_secret: str = field(
        default_factory=lambda: os.getenv("CHATOPS_SIGN_SECRET", "").strip()
    )
    # 飞书自建应用机器人长连接（WebSocket，无需公网域名与回调地址，统一收指令+主动发卡片）
    feishu_app_id: str = field(
        default_factory=lambda: os.getenv("FEISHU_APP_ID", "").strip()
    )
    feishu_app_secret: str = field(
        default_factory=lambda: os.getenv("FEISHU_APP_SECRET", "").strip()
    )
    feishu_chat_id: str = field(
        default_factory=lambda: os.getenv("FEISHU_CHAT_ID", "").strip()
    )
    host_project_dir: str = field(
        default_factory=lambda: os.getenv("HOST_PROJECT_DIR", "/opt/opspilot").rstrip("/")
    )

    # 基础设施地址与路径
    prometheus_url: str = field(
        default_factory=lambda: os.getenv("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
    )
    demo_service_url: str = field(
        default_factory=lambda: os.getenv("DEMO_SERVICE_URL", "http://demo-service:8001").rstrip("/")
    )
    database_path: Path = field(
        default_factory=lambda: Path(os.getenv("DATABASE_PATH", "./data/opspilot.db"))
    )
    knowledge_base_dir: Path = field(
        default_factory=lambda: Path(os.getenv("KNOWLEDGE_BASE_DIR", "../knowledge_base"))
    )
    chaos_disk_dir: Path = field(
        default_factory=lambda: Path(os.getenv("CHAOS_DISK_DIR", "../data/chaos_disk"))
    )
    managed_containers: list[str] = field(
        default_factory=lambda: _parse_csv(
            os.getenv("MANAGED_CONTAINERS"), ["opspilot-demo-service"]
        )
    )

    @property
    def effective_llm_mode(self) -> str:
        """如果配置为 llm 但未填写 API Key，安全降级为 mock 模式避免报错。"""
        if self.llm_mode == "llm" and self.llm_api_key:
            return "llm"
        return "mock"


    @property
    def feishu_app_enabled(self) -> bool:
        """是否已配置飞书自建应用凭证（启用长连接收指令 + 应用机器人统一发卡片）。"""
        return bool(self.feishu_app_id and self.feishu_app_secret)


settings = Settings()
