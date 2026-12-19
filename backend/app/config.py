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


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if not value or not value.strip():
        return list(default)
    items = [item.strip() for item in value.split(",") if item.strip()]
    return items or list(default)


@dataclass
class Settings:
    # LLM 配置（默认 auto：只要填了 LLM_API_KEY 就自动启用真实大模型，留空自动走本地零成本 mock 模式）
    llm_mode: str = field(default_factory=lambda: _env_str("LLM_MODE", "auto").lower())
    llm_api_key: str = field(default_factory=lambda: _env_str("LLM_API_KEY", ""))
    llm_base_url: str = field(
        default_factory=lambda: _env_str("LLM_BASE_URL", "https://api.deepseek.com/v1")
    )
    llm_model: str = field(default_factory=lambda: _env_str("LLM_MODEL", "deepseek-chat"))
    llm_timeout_seconds: int = field(
        default_factory=lambda: _env_int("LLM_TIMEOUT_SECONDS", 45)
    )
    llm_temperature: float = field(
        default_factory=lambda: _env_float("LLM_TEMPERATURE", 0.2)
    )

    # 告警收敛降噪参数
    alert_correlation_window_seconds: int = field(
        default_factory=lambda: _env_int("ALERT_CORRELATION_WINDOW_SECONDS", 120)
    )
    alert_dedup_cooldown_seconds: int = field(
        default_factory=lambda: _env_int("ALERT_DEDUP_COOLDOWN_SECONDS", 60)
    )

    # 安全风控与白名单 AI 自动自愈护栏（仅支持托管无状态容器重启，受容器白名单 + 冷却期 + 每小时熔断保护）
    auto_remediate_l1: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("AUTO_REMEDIATE_L1"), True)
    )
    l1_auto_actions: list[str] = field(
        default_factory=lambda: _parse_csv(
            os.getenv("L1_AUTO_ACTIONS"),
            ["restart_container"],
        )
    )
    remediation_cooldown_seconds: int = field(
        default_factory=lambda: _env_int("REMEDIATION_COOLDOWN_SECONDS", 300)
    )
    remediation_max_per_hour: int = field(
        default_factory=lambda: _env_int("REMEDIATION_MAX_PER_HOUR", 3)
    )
    post_check_delay_seconds: int = field(
        default_factory=lambda: _env_int("POST_CHECK_DELAY_SECONDS", 8)
    )
    reconcile_interval_seconds: int = field(
        default_factory=lambda: _env_int("RECONCILE_INTERVAL_SECONDS", 5)
    )
    data_retention_days: int = field(
        default_factory=lambda: _env_int("DATA_RETENTION_DAYS", 30)
    )

    # ChatOps 双向通知与入站指令安全校验
    chatops_provider: str = field(
        default_factory=lambda: _env_str("CHATOPS_PROVIDER", "none").lower()
    )
    chatops_webhook_url: str = field(default_factory=lambda: _env_str("CHATOPS_WEBHOOK_URL", ""))
    chatops_verify_token: str = field(default_factory=lambda: _env_str("CHATOPS_VERIFY_TOKEN", ""))
    chatops_sign_secret: str = field(default_factory=lambda: _env_str("CHATOPS_SIGN_SECRET", ""))
    # 可选管理写接口鉴权密钥（留空则免鉴权；设置后 /policy、/approve、/prune 等写接口须携带 X-OpsPilot-Token）
    api_admin_token: str = field(default_factory=lambda: _env_str("API_ADMIN_TOKEN", ""))

    # 飞书自建应用机器人长连接（WebSocket，无需公网域名与回调地址，统一收指令 + 卡片按钮 + 主动发卡片）
    feishu_app_id: str = field(default_factory=lambda: _env_str("FEISHU_APP_ID", ""))
    feishu_app_secret: str = field(default_factory=lambda: _env_str("FEISHU_APP_SECRET", ""))
    feishu_chat_id: str = field(default_factory=lambda: _env_str("FEISHU_CHAT_ID", ""))

    # 基础设施地址与路径
    prometheus_url: str = field(
        default_factory=lambda: _env_str("PROMETHEUS_URL", "http://prometheus:9090").rstrip("/")
    )
    database_path: Path = field(
        default_factory=lambda: Path(_env_str("DATABASE_PATH", "./data/opspilot.db"))
    )
    knowledge_base_dir: Path = field(
        default_factory=lambda: Path(_env_str("KNOWLEDGE_BASE_DIR", "../knowledge_base"))
    )
    managed_containers: list[str] = field(
        default_factory=lambda: _parse_csv(os.getenv("MANAGED_CONTAINERS"), [])
    )

    @property
    def effective_llm_mode(self) -> str:
        """
        auto / llm 模式下只要填写了 LLM_API_KEY 即启用真实大模型；
        显式指定 mock 或未填写 API Key 时安全回落本地零成本 mock 取证模式。
        """
        if self.llm_mode == "mock":
            return "mock"
        if self.llm_api_key:
            return "llm"
        return "mock"

    @property
    def feishu_app_enabled(self) -> bool:
        """是否已配置飞书自建应用凭证（启用长连接收指令 + 应用机器人统一发卡片）。"""
        return bool(self.feishu_app_id and self.feishu_app_secret)


settings = Settings()
