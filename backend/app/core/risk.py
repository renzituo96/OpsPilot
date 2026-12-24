import re
import socket
from dataclasses import dataclass, field
from typing import Any

TIER_STATELESS = "stateless"
TIER_STATEFUL = "stateful"
TIER_CRITICAL = "critical"
TIER_SELF = "self"

DECISION_AUTO = "auto"
DECISION_ESCALATE = "escalate"

RISK_DISPLAY: dict[str, str] = {
    DECISION_AUTO: "🟢 可控故障（安全护栏内自动自愈）",
    DECISION_ESCALATE: "🔴 高危/不可自愈（仅告警转人工）",
}

SELF_INFRA_NAMES: set[str] = {
    "opspilot",
    "opspilot-backend",
    "opspilot-prometheus",
    "opspilot-alertmanager",
    "opspilot-grafana",
    "opspilot-cadvisor",
    "opspilot-node-exporter",
    "opspilot-blackbox",
    "blackbox-exporter",
}

STATEFUL_IMAGE_REPOS: set[str] = {
    "mysql",
    "mariadb",
    "percona-server",
    "postgres",
    "postgresql",
    "pgvector",
    "postgis",
    "mongo",
    "mongodb",
    "redis",
    "valkey",
    "keydb",
    "dragonfly",
    "memcached",
    "kafka",
    "zookeeper",
    "rabbitmq",
    "activemq",
    "rocketmq",
    "nats",
    "pulsar",
    "elasticsearch",
    "opensearch",
    "solr",
    "clickhouse",
    "tidb",
    "tikv",
    "cockroach",
    "cockroachdb",
    "cassandra",
    "scylla",
    "influxdb",
    "timescaledb",
    "oracle-database",
    "mssql",
    "mssql-server",
    "sqlserver",
    "neo4j",
    "milvus",
    "qdrant",
    "weaviate",
    "chroma",
    "minio",
    "ceph",
    "etcd",
    "consul",
    "nacos",
    "harbor",
    "vault",
    "prometheus",
    "alertmanager",
    "grafana",
    "loki",
    "victoriametrics",
}

# 仅匹配明确的中间件仓库后缀（排除 redis-gateway 这类无状态网关镜像名）
STATEFUL_IMAGE_PATTERN = re.compile(
    r"(?i)^(mysql|mariadb|postgres|postgresql|mongo|redis|kafka|rabbitmq|elasticsearch|clickhouse)"
    r"[-_](server|db|database|cluster|ce|oss)$"
)

GENERIC_RUNTIME_IMAGE_REPOS: set[str] = {
    "nginx",
    "openresty",
    "httpd",
    "caddy",
    "traefik",
    "envoy",
    "haproxy",
    "openjdk",
    "eclipse-temurin",
    "temurin",
    "java",
    "python",
    "node",
    "golang",
    "alpine",
    "debian",
    "ubuntu",
    "centos",
    "rockylinux",
    "dotnet",
    "aspnet",
    "php",
    "ruby",
}

# 容器名兜底强数据库特征（注意不含 store / gateway 等极易误判词）
STATEFUL_NAME_RE = re.compile(
    r"(?i)(^|[^a-z0-9])(mysql|mariadb|postgres|postgresql|mongo|mongodb|redis|valkey|"
    r"kafka|zookeeper|rabbitmq|elasticsearch|clickhouse|minio|etcd)($|[^a-z0-9])"
)

RESTART_FUTILE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)(SyntaxError|IndentationError|ModuleNotFoundError|ImportError|"
            r"NoClassDefFoundError|ClassNotFoundException|Cannot find module|compilation failed)"
        ),
        "应用代码语法或依赖导入错误",
    ),
    (
        re.compile(r"(?i)(Address already in use|bind:\s*address already in use|EADDRINUSE)"),
        "监听端口冲突 (Address already in use)",
    ),
    (
        re.compile(r"(?i)(No space left on device|ENOSPC)"),
        "磁盘空间已满 (No space left on device)",
    ),
    (
        re.compile(
            r"(?i)(missing required env|invalid configuration|config file not found|"
            r"configuration error|failed to load config|permission denied)"
        ),
        "配置缺失/配置非法或文件权限错误",
    ),
    (
        re.compile(r"(?i)(executable file not found|no such file or directory.*(?:/bin/|entrypoint|python|java))"),
        "启动入口命令或文件不存在",
    ),
    (
        re.compile(r"(?i)(Access denied for user|password authentication failed)"),
        "数据库账号认证失败（密码/权限配置错误）",
    ),
]

RUNNING_AUTO_HEAL_ALERTS: set[str] = {
    "ContainerUnhealthy",
    "ContainerHttp5xx",
    "ContainerPortUnreachable",
    "ServiceProbeFailed",
    "ContainerHighCPU",
    "ContainerHighMemory",
    "ContainerRestartingFrequently",
    "ContainerCrashLoop",
}


def _repo_name(image: str) -> str:
    ref = (image or "").strip().split("@", 1)[0]
    last_slash = ref.rsplit("/", 1)[-1]
    return last_slash.split(":", 1)[0].lower()


def is_self_container(
    name: str,
    *,
    container_id: str = "",
    labels: dict[str, str] | None = None,
) -> bool:
    low = (name or "").strip().lower()
    # 精确匹配平台组件名或 compose 项目标签，避免业务容器恰好以 opspilot- 开头被永久误判豁免
    if low in SELF_INFRA_NAMES:
        return True
    lbls = labels or {}
    if str(lbls.get("com.docker.compose.project", "")).lower() == "opspilot" and (
        str(lbls.get("com.docker.compose.service", "")).lower()
        in {
            "opspilot-backend",
            "prometheus",
            "alertmanager",
            "grafana",
            "cadvisor",
            "node-exporter",
            "blackbox-exporter",
        }
    ):
        return True
    try:
        host_id = socket.gethostname().strip().lower()
        if container_id and host_id and container_id.lower().startswith(host_id):
            return True
    except Exception:
        pass
    return False


def is_stateful_service(name: str, *, image: str = "") -> bool:
    """内置有状态兜底识别：镜像仓库精确识别 > 通用运行镜像排除 > 容器名强特征（显式分级统一在 services.yaml 配置）。"""
    repo = _repo_name(image)
    if repo in STATEFUL_IMAGE_REPOS or STATEFUL_IMAGE_PATTERN.match(repo):
        return True
    if repo in GENERIC_RUNTIME_IMAGE_REPOS:
        return False
    return bool(STATEFUL_NAME_RE.search(name or ""))


ATTENTION_ALERTS = {"ServiceSlowResponse", "ContainerLogErrorStorm"}
LEVEL_LABELS = {"P1": "P1 紧急", "P2": "P2 重要", "P3": "P3 关注"}
LEVEL_RANK = {"P1": 3, "P2": 2, "P3": 1}


def classify_alert_level(
    incident: dict[str, Any],
    report: Any | None = None,
    kind: str = "high_risk",
) -> str:
    """企业级告警三级分类：P1 紧急（红卡@人）/ P2 重要（橙卡不@all）/ P3 关注（黄卡不@）。"""
    rep = report.model_dump() if hasattr(report, "model_dump") else dict(report or {})
    severity = str(incident.get("severity") or "").lower()
    category = str(incident.get("category") or "")
    tier = str(incident.get("tier") or "").lower()
    alert_names = set(incident.get("alert_names") or [])
    fclass = str(rep.get("failure_class") or "")

    # 1) 自愈失败 / 大模型诊断失败（无法排除严重风险）-> P1 紧急
    if kind == "self_heal_failed" or fclass == "llm_diagnosis_failed":
        return "P1"

    # 2) 有状态 / 核心标红服务自身异常 -> P1 紧急
    if tier in ("stateful", "critical") or fclass in ("stateful", "stateful_or_critical"):
        return "P1"

    # 3) 宿主机磁盘清理后仍超阈值或清理失败 -> P1 紧急（随时写满影响全局）
    if fclass == "host_disk":
        return "P1"

    # 4) 正常退出/人工停机：即使被外部探活以 critical 级别上报，也只作 P3 关注提醒（不 @all、不触发 P1 红卡）
    if fclass == "clean_stop":
        return "P3"

    # 5) P3 关注苗头：服务仍可用（warning 级），仅响应变慢或纯日志报错增多，且不是硬错/上游故障
    if (
        severity == "warning"
        and alert_names
        and alert_names.issubset(ATTENTION_ALERTS)
        and fclass not in ("hard_error", "upstream")
    ):
        return "P3"

    # 5) P2 重要非致命：代码/配置硬错误、上游依赖故障 -> 橙卡，不 @all
    if fclass in ("hard_error", "upstream") or category in ("syntax", "config"):
        return "P2"

    # 6) 其余 critical 级可用性/5xx/OOM/资源过载故障 -> P1 紧急
    if severity == "critical":
        return "P1"

    # 7) 其余需人工关注的非 critical 事件 -> P2 重要
    return "P2"


def classify_container_tier(
    name: str,
    *,
    image: str = "",
    container_id: str = "",
    labels: dict[str, str] | None = None,
    tier_override: str = "",
) -> str:
    if is_self_container(name, container_id=container_id, labels=labels):
        return TIER_SELF
    chosen = (tier_override or "").strip().lower()
    if chosen in (TIER_STATELESS, TIER_STATEFUL, TIER_CRITICAL):
        return chosen
    return TIER_STATEFUL if is_stateful_service(name, image=image) else TIER_STATELESS


def detect_restart_futile_reason(log_text: str | None) -> str | None:
    if not log_text:
        return None
    for pat, label in RESTART_FUTILE_PATTERNS:
        if pat.search(log_text):
            return label
    return None


def detect_disk_full_reason(log_text: str | None) -> bool:
    return bool(log_text and re.search(r"(?i)(No space left on device|ENOSPC)", log_text))


@dataclass
class RemediationDecision:
    decision: str  # auto | escalate
    action: str  # restart_container | cleanup_docker_disk | manual_escalation
    target: str
    reason: str
    failure_class: str
    tier: str = TIER_STATELESS
    is_stateful: bool = False
    is_self_protected: bool = False
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "display": RISK_DISPLAY.get(self.decision, self.decision),
            "action": self.action,
            "target": self.target,
            "reason": self.reason,
            "failure_class": self.failure_class,
            "tier": self.tier,
            "is_stateful": self.is_stateful,
            "is_self_protected": self.is_self_protected,
            "warnings": self.warnings,
        }


def assess_remediation_decision(
    *,
    incident: dict[str, Any],
    report: Any,
    container_info: dict[str, Any] | None = None,
    confidence_threshold: float = 0.75,
) -> RemediationDecision:
    """二分决策：仅无状态、非上游宕机、非硬错、满足自愈类型且置信度达标的故障自动修复，其余一律高危告警。"""
    rep = report.model_dump() if hasattr(report, "model_dump") else dict(report)
    service = str(incident.get("service") or "")
    container = str(incident.get("container") or "")
    alert_names = set(incident.get("alert_names") or [])
    category = str(incident.get("category") or "")
    failure_class = str(rep.get("failure_class") or "unknown")
    rec_action = str(rep.get("recommended_action") or "manual_escalation")
    confidence = float(rep.get("confidence") or 0.0)

    # 1) 宿主机磁盘告警 -> 选项 B：先自动无害清理 Docker 悬空缓存，清理后复检仍超阈值再升级告警
    if category == "disk" or "HostRootDiskLow" in alert_names or failure_class == "host_disk" or (
        rec_action == "cleanup_docker_disk" and (failure_class in ("host_disk", "unknown"))
    ):
        return RemediationDecision(
            decision=DECISION_AUTO,
            action="cleanup_docker_disk",
            target="docker-host",
            reason="宿主机磁盘水位告警：按策略 B 先自动清理无用 Docker 悬空镜像与构建缓存并复检水位。",
            failure_class="host_disk",
        )

    target = container
    cinfo = container_info or {}
    labels = cinfo.get("labels") if isinstance(cinfo.get("labels"), dict) else {}
    image = str(cinfo.get("image") or "")
    cid = str(cinfo.get("container_id") or "")
    tier = str(cinfo.get("tier") or incident.get("tier") or "")
    if tier not in (TIER_STATELESS, TIER_STATEFUL, TIER_CRITICAL, TIER_SELF):
        tier = classify_container_tier(target or service, image=image, container_id=cid, labels=labels)

    # 2) 控制面与红线保护
    if (
        tier == TIER_SELF
        or is_self_container(target or service, container_id=cid, labels=labels)
        or cinfo.get("managed") is False
    ):
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target or service,
            reason=f"目标 `{target or service}` 属于 OpsPilot 控制面自身或显式保护对象，系统红线禁止自动变更。",
            failure_class="self_protected",
            tier=tier or TIER_SELF,
            is_self_protected=True,
        )

    if cinfo.get("external") or incident.get("external"):
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target or service,
            reason=f"`{service}` 是 services.yaml 声明的外部 URL 服务（非本机 Docker 容器），不支持自动重启操作，转人工处理。",
            failure_class="external_service",
            tier=tier,
        )

    # 3) 有状态与核心标红服务严禁自动操作
    if tier in (TIER_STATEFUL, TIER_CRITICAL) or is_stateful_service(target, image=image):
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=f"`{target}` 属于有状态（tier={tier}）或核心关键服务，严禁 AI 自动重启/清理，转人工处置。",
            failure_class="stateful_or_critical",
            tier=tier,
            is_stateful=True,
        )

    # 4) 宿主机 CPU / 内存等非磁盘资源告警（非具体业务容器故障）-> 高危告警 + TopN 定位
    if not target or service == "cloud-host":
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target or service,
            reason="宿主机级资源告警（非单一无状态容器可控故障），仅输出 TopN 定位与排查命令供人工处理。",
            failure_class="host_resource",
        )

    if container_info is not None and not container_info.get("ok", False):
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=f"无法获取目标容器 `{target}` 实时状态（容器可能不存在或 Docker API 异常），禁止盲目操作。",
            failure_class="status_unknown",
            tier=tier,
        )

    # 5) 上游依赖宕机 / 代码配置硬错 / 人工升级建议
    if failure_class == "upstream" or rep.get("failure_class") == "upstream":
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=f"根因指向上下游依赖异常（{rep.get('action_reason') or '上游服务不可用'}），重启下游容器无效且会加剧抖动。",
            failure_class="upstream",
            tier=tier,
        )

    futile_class = failure_class in (
        "hard_error",
        "code_bug",
        "config_error",
        "restart_futile",
    )
    if futile_class or rec_action == "manual_escalation":
        reason = rep.get("action_reason") or "诊断为代码/配置/重启无效类硬故障，严禁盲目重启。"
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=str(reason),
            failure_class=failure_class if futile_class else "diagnosed_manual",
            tier=tier,
        )

    # 6) 置信度门槛
    if confidence < confidence_threshold:
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=f"诊断置信度 {confidence:.2f} 低于自动自愈门槛 {confidence_threshold:.2f}，转人工核实。",
            failure_class="low_confidence",
            tier=tier,
        )

    # 7) 容器实时状态与故障类型校验（支持运行中假死/5xx 无状态容器优雅重启）
    if not cinfo:
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=f"缺少容器 `{target}` 实时运行态证据，禁止盲目自动重启。",
            failure_class="status_unknown",
            tier=tier,
        )

    running = bool(cinfo.get("running"))
    status_str = str(cinfo.get("status") or "").lower()
    exit_code = int(cinfo.get("exit_code") or 0)
    oom_killed = bool(cinfo.get("oom_killed"))

    if not running:
        # 正常退出 ExitCode=0 通常源于人工 docker stop 或业务主动退出，避免误拉起已人工停止的服务
        if exit_code == 0 and not oom_killed and status_str in ("exited", "created"):
            return RemediationDecision(
                decision=DECISION_ESCALATE,
                action="manual_escalation",
                target=target,
                reason=f"容器 `{target}` 以 ExitCode=0 正常退出（可能为人工 `docker stop` 或计划内停止），为避免误拉起人工已停服务，转人工核实。",
                failure_class="clean_stop",
                tier=tier,
            )
        if status_str not in ("exited", "dead", "created", "restarting") and not oom_killed:
            return RemediationDecision(
                decision=DECISION_ESCALATE,
                action="manual_escalation",
                target=target,
                reason=f"容器 `{target}` 状态 `{status_str}` 不属于明确可自愈异常，转人工核查。",
                failure_class="unsupported_state",
                tier=tier,
            )
        return RemediationDecision(
            decision=DECISION_AUTO,
            action="restart_container",
            target=target,
            reason=f"无状态容器 `{target}` 异常退出/OOM（status={status_str}, exit={exit_code}, oom={oom_killed}），且已排除上游宕机与硬报错，允许自动拉起。",
            failure_class=failure_class if failure_class != "unknown" else "crash",
            tier=tier,
        )

    # 运行中容器：仅特定自愈类型允许优雅重启（排除纯日志噪音/轻微延迟抖动/宿主机告警）
    has_5xx_signal = category == "http_5xx" and any("5xx" in a.lower() for a in alert_names)
    can_running_heal = bool(alert_names & RUNNING_AUTO_HEAL_ALERTS) or has_5xx_signal
    if not can_running_heal:
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=f"告警类型（{', '.join(sorted(alert_names)) or category}）不属于运行态容器明确可自愈类型（假死/5xx/Unhealthy/高负载卡死），转人工排查。",
            failure_class="non_self_healable_type",
            tier=tier,
        )

    if "ContainerHighCPU" in alert_names and confidence < max(confidence_threshold, 0.8):
        return RemediationDecision(
            decision=DECISION_ESCALATE,
            action="manual_escalation",
            target=target,
            reason=f"高 CPU 负载自动重启需更高置信度（≥0.80），当前 {confidence:.2f}，转人工分析热点代码。",
            failure_class="low_confidence",
            tier=tier,
        )

    health = str(cinfo.get("health") or "").lower()
    symptom = "Healthcheck unhealthy" if health == "unhealthy" else (
        "持续 HTTP 5xx" if "ContainerHttp5xx" in alert_names or category == "http_5xx" else (
            "端口假死/探活失败" if ("ContainerPortUnreachable" in alert_names or "ServiceProbeFailed" in alert_names) else "高负载/抖动卡死"
        )
    )
    return RemediationDecision(
        decision=DECISION_AUTO,
        action="restart_container",
        target=target,
        reason=f"无状态业务容器 `{target}` 运行中但出现「{symptom}」（置信度 {confidence:.2f}），已排除上游依赖宕机与硬报错，允许优雅重启止损（受冷却/熔断保护）。",
        failure_class=failure_class if failure_class != "unknown" else "hang_or_5xx",
        tier=tier,
    )
