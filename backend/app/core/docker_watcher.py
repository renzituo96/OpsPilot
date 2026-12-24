import hashlib
import logging
import re
import socket
import threading
import time
from collections import deque
from datetime import datetime
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from app.core.risk import TIER_CRITICAL, TIER_SELF, TIER_STATEFUL, classify_container_tier
from app.models import AlertItem

try:
    import docker
except ImportError:  # pragma: no cover
    docker = None  # type: ignore[assignment]

logger = logging.getLogger("opspilot.docker_watcher")

# 常见 HTTP 业务端口（刻意排除 443，避免 TLS 端口被误判为明文 HTTP；443 走 TCP 或显式 https probe_url）
COMMON_HTTP_PORTS: set[int] = {80, 3000, 5000, 8000, 8080, 8081, 8088, 8888, 9000}

LOG_ERROR_LINE_RE = re.compile(
    r"(?i)(\b(ERROR|FATAL|PANIC|CRITICAL)\b|"
    r"Traceback \(most recent call last\)|"
    r"OutOfMemoryError|NullPointerException|UnhandledPromiseRejection|"
    r"ConnectionRefusedError|OperationalError|"
    r"HTTP/\d(?:\.\d)?\"\s+5\d{2}\b|"
    r"\bstatus[=:]\s*5\d{2}\b)"
)

LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$")


def parse_docker_timestamp(iso_str: str | None) -> float:
    if not iso_str or iso_str.startswith("0001-01-01"):
        return 0.0
    s = str(iso_str).strip().replace("Z", "+00:00")
    match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(.*)$", s)
    if match:
        base, frac, tz = match.groups()
        s = f"{base}.{frac[:6].ljust(6, '0')}{tz}" if frac else f"{base}{tz}"
    try:
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0


def safe_compile_regex(pattern: str | None) -> re.Pattern[str] | None:
    if not pattern or not str(pattern).strip():
        return None
    try:
        return re.compile(str(pattern))
    except re.error as exc:
        logger.warning("忽略非法日志排除正则 %r: %s", pattern, exc)
        return None


def probe_endpoint(
    *,
    host: str,
    port: int,
    scheme: str = "tcp",
    path: str = "/",
    timeout: float = 2.5,
    http_fallback_tcp: bool = False,
) -> dict[str, Any]:
    """主动业务探活：HTTP < 500 视为进程存活（2xx/3xx/4xx 在线，5xx/超时/拒连异常）；自动猜测的 HTTP 端口若协议不符（非超时）自动 TCP 兜底。"""
    start = time.perf_counter()
    scheme_low = (scheme or "tcp").lower()

    if scheme_low in ("http", "https"):
        norm_path = path if path.startswith("/") else f"/{path}"
        url = f"{scheme_low}://{host}:{int(port)}{norm_path}"
        try:
            with httpx.Client(timeout=timeout, follow_redirects=False, verify=False) as client:
                resp = client.get(url)
            ms = int((time.perf_counter() - start) * 1000)
            ok = resp.status_code < 500
            return {
                "ok": ok,
                "protocol": scheme_low,
                "target": url,
                "status_code": resp.status_code,
                "latency_ms": ms,
                "error": "" if ok else f"HTTP 服务端异常状态码 {resp.status_code}",
            }
        except httpx.TimeoutException as exc:
            # 超时说明端口可能在监听但应用假死，绝不能用 TCP 兜底掩盖
            ms = int((time.perf_counter() - start) * 1000)
            return {
                "ok": False,
                "protocol": scheme_low,
                "target": url,
                "status_code": None,
                "latency_ms": ms,
                "error": f"HTTP 探测超时: {exc}",
            }
        except Exception as exc:
            if http_fallback_tcp:
                tcp_res = probe_tcp(host=host, port=int(port), timeout=timeout)
                if tcp_res["ok"]:
                    tcp_res["protocol"] = "tcp-fallback"
                    tcp_res["note"] = f"非 HTTP 协议端口，TCP 存活（{exc}）"
                    return tcp_res
            ms = int((time.perf_counter() - start) * 1000)
            return {
                "ok": False,
                "protocol": scheme_low,
                "target": url,
                "status_code": None,
                "latency_ms": ms,
                "error": f"HTTP 探测失败: {exc}",
            }

    return probe_tcp(host=host, port=int(port), timeout=timeout)


def probe_tcp(*, host: str, port: int, timeout: float = 2.5) -> dict[str, Any]:
    start = time.perf_counter()
    target = f"tcp://{host}:{int(port)}"
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            pass
        ms = int((time.perf_counter() - start) * 1000)
        return {
            "ok": True,
            "protocol": "tcp",
            "target": target,
            "status_code": None,
            "latency_ms": ms,
            "error": "",
        }
    except Exception as exc:
        ms = int((time.perf_counter() - start) * 1000)
        return {
            "ok": False,
            "protocol": "tcp",
            "target": target,
            "status_code": None,
            "latency_ms": ms,
            "error": f"TCP 端口连接失败: {exc}",
        }


def probe_endpoint_entry(ep: dict[str, Any], timeout: float = 2.5) -> dict[str, Any]:
    return probe_endpoint(
        host=ep["host"],
        port=int(ep["port"]),
        scheme=ep.get("scheme", "tcp"),
        path=ep.get("path", "/"),
        timeout=timeout,
        http_fallback_tcp=bool(ep.get("http_fallback_tcp", False)),
    )


def get_self_network_context(docker_client: Any) -> tuple[set[str], str | None]:
    if docker_client is None:
        return set(), None
    try:
        hostname = socket.gethostname().strip()
        me = docker_client.containers.get(hostname)
        me.reload()
        networks = ((me.attrs or {}).get("NetworkSettings") or {}).get("Networks") or {}
        names = set(networks.keys())
        gateway = None
        for net_cfg in networks.values():
            if isinstance(net_cfg, dict) and net_cfg.get("Gateway"):
                gateway = str(net_cfg["Gateway"])
                break
        return names, gateway
    except Exception:
        return set(), None


def inspect_container_summary(container: Any, tier_override: str = "") -> dict[str, Any]:
    attrs = getattr(container, "attrs", None) or {}
    raw_state = attrs.get("State") or {}
    state = raw_state if isinstance(raw_state, dict) else {"Status": str(raw_state), "Running": str(raw_state) == "running"}
    cfg_block = attrs.get("Config") or {}
    host_cfg = attrs.get("HostConfig") or {}
    labels = cfg_block.get("Labels") if isinstance(cfg_block.get("Labels"), dict) else {}

    name = str(getattr(container, "name", "") or attrs.get("Name", "")).lstrip("/")
    cid = str(getattr(container, "id", "") or attrs.get("Id", ""))
    # 直接从已返回的 Config.Image 读取镜像引用，避免 container.image.tags 触发额外的 Docker inspect_image API 阻塞调用
    image = str(cfg_block.get("Image") or "")
    status = str(state.get("Status") or getattr(container, "status", "unknown")).lower()
    running = bool(state.get("Running", status == "running"))
    oom_killed = bool(state.get("OOMKilled", False))
    try:
        exit_code = int(state.get("ExitCode", 0) or 0)
    except (TypeError, ValueError):
        exit_code = 0
    restart_count = int(attrs.get("RestartCount", 0) or 0)
    health = str(((state.get("Health") or {}).get("Status") or "")).lower()
    mem_limit = host_cfg.get("Memory", 0) or 0

    tier = tier_override or classify_container_tier(
        name, image=image, container_id=cid, labels=labels
    )
    service_type = (
        TIER_SELF
        if tier == TIER_SELF
        else (TIER_STATEFUL if tier in (TIER_STATEFUL, TIER_CRITICAL) else "stateless")
    )
    return {
        "ok": True,
        "container": name,
        "container_id": cid[:12],
        "image": image,
        "status": status,
        "running": running,
        "oom_killed": oom_killed,
        "exit_code": exit_code,
        "restart_count": restart_count,
        "health": health,
        "started_at": state.get("StartedAt", ""),
        "finished_at": state.get("FinishedAt", ""),
        "memory_limit_mb": round(mem_limit / (1024 * 1024), 1) if mem_limit else None,
        "labels": labels,
        "tier": tier,
        "owner": "",
        "service_type": service_type,
        "_attrs": attrs,
    }


def list_host_containers(docker_client: Any = None, include_stopped: bool = True) -> list[dict[str, Any]]:
    client = docker_client
    if client is None:
        if docker is None:
            return []
        try:
            client = docker.from_env(timeout=20)
        except Exception:
            return []
    try:
        raw_list = client.containers.list(all=include_stopped)
    except Exception as exc:
        logger.debug("列举 Docker 容器失败: %s", exc)
        return []

    items = []
    for c in raw_list:
        try:
            summary = inspect_container_summary(c)
        except Exception:
            continue
        summary.pop("_attrs", None)
        items.append(summary)
    items.sort(key=lambda x: (x["service_type"] == "self", not x["running"], x["container"]))
    return items


def _tcp_ports_from_attrs(attrs: dict[str, Any]) -> list[int]:
    net_settings = attrs.get("NetworkSettings") or {}
    ports_map = net_settings.get("Ports") or {}
    exposed_ports = (attrs.get("Config") or {}).get("ExposedPorts") or {}
    ports: list[int] = []
    for raw_key in list(ports_map.keys()) + list(exposed_ports.keys()):
        if not str(raw_key).endswith("/tcp"):
            continue
        try:
            p = int(str(raw_key).split("/", 1)[0])
        except ValueError:
            continue
        if p not in ports:
            ports.append(p)
    ports.sort(key=lambda p: (0 if p in COMMON_HTTP_PORTS else 1, p))
    return ports


def extract_container_endpoints(
    attrs: dict[str, Any],
    *,
    service_type: str = "stateless",
    tier: str = "",
    shared_networks: set[str] | None = None,
    host_gateway_ip: str | None = None,
    probe_url: str = "",
    probe_port: int = 0,
    probe_scheme: str = "",
    max_ports: int = 4,
) -> list[dict[str, Any]]:
    """
    多策略端点提取（支持多端口、跨网容器 IP、宿主机映射端口与 host 网络）：
    优先级：显式 probe_url > 显式 probe_port > 容器内网 IP 全端口（自动判断 HTTP/TCP） > 宿主机映射端口。
    注意：显式 probe_url 返回条目 explicit=True，探活结果权威，绝不因 5xx 降级 TCP 掩盖。
    """
    effective_tier = tier or ("stateful" if service_type == "stateful" else "stateless")

    explicit_url = (probe_url or "").strip()
    if explicit_url:
        parsed = urlparse(explicit_url)
        scheme = (parsed.scheme or "http").lower()
        host = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        primary: dict[str, Any] = {
            "host": host,
            "port": int(port),
            "scheme": scheme,
            "path": path,
            "url": explicit_url,
            "direct": True,
            "explicit": True,
            "http_fallback_tcp": False,
        }
        result = [primary]
        # 若显式 URL 用的是容器名且后端不在同网络导致 DNS 不可解析，提供同协议容器 IP 候选兜底（仅在原地址网络不可达时尝试）
        shared = shared_networks or set()
        networks = ((attrs.get("NetworkSettings") or {}).get("Networks") or {})
        for net_name, net_cfg in networks.items():
            if not isinstance(net_cfg, dict):
                continue
            ip = str(net_cfg.get("IPAddress") or "").strip()
            if not ip:
                continue
            if shared and net_name not in shared:
                continue
            if ip != host:
                url = f"{scheme}://{ip}:{int(port)}{path}" if scheme in ("http", "https") else f"tcp://{ip}:{int(port)}"
                result.append(
                    {
                        "host": ip,
                        "port": int(port),
                        "scheme": scheme,
                        "path": path,
                        "url": url,
                        "direct": True,
                        "explicit": True,
                        "http_fallback_tcp": False,
                    }
                )
        return result

    net_settings = attrs.get("NetworkSettings") or {}
    networks = net_settings.get("Networks") or {}
    ports_map = net_settings.get("Ports") or {}
    shared = shared_networks or set()

    explicit_port = int(probe_port or 0)
    ports = [explicit_port] if explicit_port > 0 else _tcp_ports_from_attrs(attrs)[:max_ports]
    endpoints: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, str]] = set()

    def _add(scheme: str, host: str, port: int, path: str, direct: bool, explicit: bool) -> None:
        key = (scheme, host, port, path)
        if (scheme, host, port, path) in seen or not host or port <= 0:
            return
        seen.add(key)
        url = (
            f"{scheme}://{host}:{port}{path}"
            if scheme in ("http", "https")
            else f"tcp://{host}:{port}"
        )
        endpoints.append(
            {
                "host": host,
                "port": int(port),
                "scheme": scheme,
                "path": path,
                "url": url,
                "direct": direct,
                "explicit": explicit,
                "http_fallback_tcp": not explicit,
            }
        )

    # 1) 容器内网 IP 直连（动态网络接入后跨网与 127.0.0.1 绑定容器均可达）；两轮收集：先共享网络 IP，再其余网络 IP
    ordered_net_names = sorted(networks.keys(), key=lambda n: (n not in shared, n))
    ip_list: list[str] = []
    for prefer_shared in (True, False):
        for net_name in ordered_net_names:
            nc = networks.get(net_name)
            if not isinstance(nc, dict):
                continue
            is_shared = (not shared) or (net_name in shared)
            if (prefer_shared and not is_shared) or (not prefer_shared and is_shared and shared):
                continue
            ip = str(nc.get("IPAddress") or "").strip()
            if ip and ip not in ip_list:
                ip_list.append(ip)

    # 无状态业务端口（含显式 probe_port）优先 HTTP 探测并在非超时协议异常时 TCP 兜底，消除非标 HTTP 端口 5xx 盲区
    explicit_http = effective_tier != "stateful"
    for port in ports:
        if explicit_port > 0:
            scheme = (probe_scheme or ("http" if explicit_http else "tcp")).lower()
        else:
            scheme = "http" if effective_tier == "stateless" else "tcp"
        for ip in ip_list[:2]:
            # probe_port 只指定端口不指定 URL 时，允许协议不符的非超时异常 TCP 兜底；probe_url 仍严格以 HTTP 结果为准
            _add(scheme, ip, port, "/", direct=True, explicit=False)

    # 2) 宿主机映射端口（经 host.docker.internal / 网关，覆盖 host 网络模式及无内网 IP 场景）
    gateway_host = host_gateway_ip
    for port in ports:
        if explicit_port > 0:
            scheme = (probe_scheme or ("http" if explicit_http else "tcp")).lower()
        else:
            scheme = "http" if effective_tier == "stateless" else "tcp"
        if not endpoints:
            for host_candidate in ["host.docker.internal"] + ([gateway_host] if gateway_host else []):
                _add(scheme, host_candidate, port, "/", direct=False, explicit=False)
        # 同时补充映射到宿主机的 HostPort（当与容器端口不同或需走宿主机入口时）
        bindings = ports_map.get(f"{port}/tcp") or []
        for b in bindings[:1]:
            if not isinstance(b, dict):
                continue
            hp_raw = b.get("HostPort")
            if hp_raw and str(hp_raw).isdigit():
                hp = int(str(hp_raw))
                host_ip = str(b.get("HostIp") or "0.0.0.0")
                h_scheme = scheme
                # 对非共享网络未直连成功的容器，经 host.docker.internal:HostPort 探测映射端口
                for host_candidate in ["host.docker.internal"] + ([gateway_host] if gateway_host and host_ip not in ("127.0.0.1", "::1") else []):
                    _add(h_scheme, host_candidate, hp, "/", direct=False, explicit=False)

    # 去重收敛端口数，避免候选爆炸（保留每个端口的容器 IP 直连优先）
    return endpoints[: max_ports * 3]


def run_multi_strategy_probe(
    attrs: dict[str, Any],
    info: dict[str, Any],
    *,
    shared_networks: set[str] | None = None,
    host_gateway_ip: str | None = None,
    probe_url: str = "",
    probe_port: int = 0,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """
    统一全链路探活降级策略：
    1. 显式 probe_url（网络不可达时可尝试同协议容器 IP 候选，但收到 HTTP 响应即以响应为准）
    2. 原生 Docker HEALTHCHECK（healthy/unhealthy 直接采用，不受网络隔离影响）
    3. 多端口直连/映射端口探测（返回所有候选端口探测结果供防抖判断）
    """
    explicit_url = (probe_url or "").strip()
    if explicit_url:
        candidates = extract_container_endpoints(
            attrs,
            service_type=info.get("service_type", "stateless"),
            tier=info.get("tier", ""),
            shared_networks=shared_networks,
            host_gateway_ip=host_gateway_ip,
            probe_url=probe_url,
            probe_port=probe_port,
        )
        first_result: dict[str, Any] | None = None
        for ep in candidates:
            res = probe_endpoint_entry(ep, timeout=timeout)
            if res.get("status_code") is not None or res.get("ok"):
                return {"ok": res["ok"], "strategy": "probe_url", "primary": res, "results": [res]}
            if first_result is None:
                first_result = res
        return {
            "ok": False,
            "strategy": "probe_url",
            "primary": first_result or {"ok": False, "error": "probe_url 探测失败"},
            "results": [first_result] if first_result else [],
        }

    health = str(info.get("health") or "").lower()
    if health in ("healthy", "unhealthy"):
        return {
            "ok": health == "healthy",
            "strategy": "healthcheck",
            "primary": {
                "ok": health == "healthy",
                "protocol": "healthcheck",
                "target": f"docker://{info.get('container', '')}/health",
                "status_code": None,
                "latency_ms": 0,
                "error": "" if health == "healthy" else "Docker 原生 Healthcheck 状态 unhealthy",
            },
            "results": [],
        }

    endpoints = extract_container_endpoints(
        attrs,
        service_type=info.get("service_type", "stateless"),
        tier=info.get("tier", ""),
        shared_networks=shared_networks,
        host_gateway_ip=host_gateway_ip,
        probe_url=probe_url,
        probe_port=probe_port,
    )
    results = [probe_endpoint_entry(ep, timeout=timeout) for ep in endpoints]
    # 容器 IP 直连与映射端口同时存在时：按「容器 IP 直连集合」优先评估，避免某个不可用映射候选干扰
    direct_results = [
        r for r, ep in zip(results, endpoints) if ep.get("direct")
    ]
    effective = direct_results or results
    return {
        "ok": all(r.get("ok") for r in effective) if effective else True,
        "strategy": "port_probe",
        "primary": next((r for r in effective if not r.get("ok")), effective[0] if effective else {"ok": True}),
        "results": effective,
        "endpoints": [ep for ep in endpoints if ep.get("direct")] or endpoints,
    }


class DockerWatcher:
    """零盲区 Docker 监测器：Events 实时流 + 周期巡检 + 多策略多端口探活 + 时间游标增量日志风暴检测。"""

    def __init__(
        self,
        docker_client: Any = None,
        *,
        enable_port_probe: bool = True,
        enable_log_watch: bool = True,
        log_error_threshold: int = 5,
        probe_grace_seconds: int = 20,
        log_max_bytes: int = 262144,
        exclude_regex: str = "",
        registry: Any = None,
    ):
        self._docker_client = docker_client
        self.enable_port_probe = enable_port_probe
        self.enable_log_watch = enable_log_watch
        self.log_error_threshold = max(2, int(log_error_threshold))
        self.probe_grace_seconds = max(0, int(probe_grace_seconds))
        self.log_max_bytes = max(16384, int(log_max_bytes))
        self.exclude_re = safe_compile_regex(exclude_regex)
        self.registry = registry

        self._lock = threading.RLock()
        self._initialized = False
        self._baseline_stopped: set[str] = set()
        self._ever_running: set[str] = set()
        self._active_anomalies: dict[str, dict[str, Any]] = {}
        self._container_images: dict[str, str] = {}
        self._manual_stop_ts: dict[str, float] = {}

        self._last_restart_count: dict[str, int] = {}
        self._restart_events: dict[str, deque[float]] = {}

        self._probe_fail_streak: dict[str, int] = {}
        self._port_fail_active: dict[str, dict[str, dict[str, Any]]] = {}
        self._self_operation_until: dict[str, float] = {}

        self._log_cursor: dict[str, float] = {}
        self._log_boundary_hashes: dict[str, set[str]] = {}
        self._log_error_window: dict[str, deque[tuple[float, str]]] = {}

        self.last_event_ts: float = 0.0
        self.event_stream_connected: bool = False

    def _get_docker(self):
        if self._docker_client is not None:
            return self._docker_client
        if docker is None:
            return None
        try:
            self._docker_client = docker.from_env(timeout=20)
        except Exception:
            return None
        return self._docker_client

    def mark_self_operation(self, name: str, duration: float = 120.0) -> None:
        """标记平台自身正在对目标容器执行重启/拉起，忽略该窗口内由本次操作引起的预期内 die/stop/kill 事件。"""
        if not name:
            return
        with self._lock:
            self._self_operation_until[name] = time.time() + max(5.0, float(duration))

    def clear_self_operation(self, name: str) -> None:
        if not name:
            return
        with self._lock:
            self._self_operation_until.pop(name, None)

    def reset_anomalies_for_containers(self, names: set[str]) -> None:
        """静默解除后重置目标容器的已报告异常标记，使下一轮 scan_once 对仍未恢复的故障重新投递告警。"""
        if not names:
            return
        with self._lock:
            for key in list(self._active_anomalies.keys()):
                if (self._active_anomalies.get(key) or {}).get("container") in names:
                    self._active_anomalies.pop(key, None)

    def _resolved_events_for_container_locked(self, name: str, reason: str) -> list[AlertItem]:
        out: list[AlertItem] = []
        for key in list(self._active_anomalies.keys()):
            meta = self._active_anomalies.get(key) or {}
            if meta.get("container") != name:
                continue
            self._active_anomalies.pop(key, None)
            out.append(
                self._build_alert(
                    status="resolved",
                    name=name,
                    alertname=key.split(":", 1)[1] if ":" in key else "ContainerCrashed",
                    severity=meta.get("severity", "critical"),
                    category=meta.get("category", "availability"),
                    summary=f"容器 {name} {reason}（{key.split(':', 1)[-1]} 解除跟踪）",
                    desc=f"{reason}，原告警异常状态已解除。",
                    tier=meta.get("tier", ""),
                    owner=meta.get("owner", ""),
                )
            )
        return out

    def _resolve_service_cfg(self, info: dict[str, Any], attrs: dict[str, Any]) -> dict[str, Any]:
        name = info["container"]
        if self.registry is not None:
            try:
                return self.registry.resolve_container_config(
                    name, labels=info.get("labels") or {}, image=info.get("image", ""), attrs=attrs
                )
            except Exception as exc:
                logger.debug("读取服务目录配置失败 (%s): %s", name, exc)
        return {
            "managed": True,
            "tier": info.get("tier") or classify_container_tier(name, image=info.get("image", "")),
            "owner": "",
            "probe_url": "",
            "probe_port": 0,
            "log_exclude": "",
        }

    def _emit_or_track(
        self,
        *,
        name: str,
        alertname: str,
        severity: str,
        category: str,
        summary: str,
        desc: str,
        seen_keys: set[str] | None,
        alerts: list[AlertItem],
        tier: str = "",
        owner: str = "",
        emit_now: bool = False,
    ) -> None:
        key = f"{name}:{alertname}"
        if seen_keys is not None:
            seen_keys.add(key)
        is_new = key not in self._active_anomalies
        if is_new:
            self._active_anomalies[key] = {
                "container": name,
                "alertname": alertname,
                "category": category,
                "severity": severity,
                "tier": tier,
                "owner": owner,
            }
        if is_new or emit_now:
            alerts.append(
                self._build_alert(
                    status="firing",
                    name=name,
                    alertname=alertname,
                    severity=severity,
                    category=category,
                    summary=summary,
                    desc=desc,
                    tier=tier or self._active_anomalies.get(key, {}).get("tier", ""),
                    owner=owner or self._active_anomalies.get(key, {}).get("owner", ""),
                )
            )

    def _build_alert(
        self,
        *,
        status: str,
        name: str,
        alertname: str,
        severity: str,
        category: str,
        summary: str,
        desc: str,
        tier: str = "",
        owner: str = "",
    ) -> AlertItem:
        return AlertItem(
            status=status,
            labels={
                "alertname": alertname,
                "service": name,
                "container": name,
                "severity": severity,
                "category": category,
                "source": "docker-watcher",
                "tier": tier,
                "owner": owner,
                "image": self._container_images.get(name, ""),
            },
            annotations={"summary": summary, "description": desc},
        )

    def process_event(self, event: dict[str, Any]) -> list[AlertItem]:
        """秒级处理 Docker Engine 原生事件（纯内存状态机，可在独立流线程安全调用）。"""
        if not isinstance(event, dict):
            return []
        ev_type = event.get("Type") or event.get("type")
        if ev_type and ev_type != "container":
            return []
        action = str(event.get("Action") or event.get("status") or "")
        actor = event.get("Actor") or {}
        attrs = actor.get("Attributes") or {}
        name = str(attrs.get("name") or "").strip()
        if not name:
            return []
        labels = {k: str(v) for k, v in attrs.items() if isinstance(v, (str, int, float))}
        if labels.get("image"):
            self._container_images[name] = str(labels["image"])
        from app.core.risk import is_self_container as _is_self_c

        if _is_self_c(name, labels={k: str(v) for k, v in attrs.items()}):
            return []
        if self.registry is not None:
            try:
                if not self.registry.resolve_container_config(
                    name, labels=labels, image=str(labels.get("image") or "")
                )["managed"]:
                    return []
            except Exception:
                pass

        now = time.time()
        alerts: list[AlertItem] = []
        self.last_event_ts = now

        with self._lock:
            for k, exp in list(self._self_operation_until.items()):
                if exp <= now:
                    self._self_operation_until.pop(k, None)

            # 平台自身重启/拉起窗口内的 stop/die 属于本次修复操作过程，不作为新崩溃告警（结果由自愈执行器真实复检）
            if action in ("die", "stop", "kill") and now < self._self_operation_until.get(name, 0.0):
                return []

            if action in ("destroy", "remove"):
                self._manual_stop_ts.pop(name, None)
                self._baseline_stopped.add(name)
                self._probe_fail_streak = {k: v for k, v in self._probe_fail_streak.items() if not k.startswith(f"{name}:")}
                self._port_fail_active.pop(name, None)
                self._ever_running.discard(name)
                return self._resolved_events_for_container_locked(name, "已被删除或销毁")

            if action == "kill":
                sig = str(attrs.get("signal", ""))
                if sig in ("15", "SIGTERM", "2", "SIGINT"):
                    self._manual_stop_ts[name] = now
                return []
            if action == "stop":
                self._manual_stop_ts[name] = now
                return []
            if action in ("start", "restart"):
                self._manual_stop_ts.pop(name, None)
                self._baseline_stopped.discard(name)
                return []
            if action == "die":
                try:
                    exit_code = int(str(attrs.get("exitCode", "0")))
                except ValueError:
                    exit_code = 0
                # 人工 docker stop / docker restart（120s 内收到 SIGTERM/SIGINT）：计划内停机，保持停机不拉起、不发崩溃告警
                if now - self._manual_stop_ts.get(name, 0.0) <= 120.0:
                    self._baseline_stopped.add(name)
                    return self._resolved_events_for_container_locked(name, "已进入人工计划停机状态")
                if exit_code == 0:
                    # ExitCode=0 正常退出不触发秒级崩溃自愈；记录基线避免误拉起人工停止的服务
                    self._baseline_stopped.add(name)
                    return []
                self._baseline_stopped.discard(name)
                self._emit_or_track(
                    name=name,
                    alertname="ContainerCrashed",
                    severity="critical",
                    category="availability",
                    summary=f"容器 {name} 异常退出（Docker die 事件，ExitCode={exit_code}）",
                    desc=f"Docker Events 秒级捕获容器退出事件（exitCode={exit_code}），非计划内停机。",
                    seen_keys=None,
                    alerts=alerts,
                    emit_now=False,
                )
                return alerts

            if action == "oom":
                self._baseline_stopped.discard(name)
                self._emit_or_track(
                    name=name,
                    alertname="ContainerOOMKilled",
                    severity="critical",
                    category="memory",
                    summary=f"容器 {name} 触发 Linux OOM Killer（Docker oom 事件）",
                    desc=f"Docker Events 秒级捕获 OOM 事件，容器 {name} 内存超限被内核强杀。",
                    seen_keys=None,
                    alerts=alerts,
                )
                return alerts

            if action.startswith("health_status:"):
                health_state = action.split(":", 1)[1].strip()
                key = f"{name}:ContainerUnhealthy"
                if health_state == "unhealthy":
                    self._emit_or_track(
                        name=name,
                        alertname="ContainerUnhealthy",
                        severity="critical",
                        category="availability",
                        summary=f"容器 {name} 健康检查异常（Docker health_status: unhealthy）",
                        desc=f"Docker Events 秒级捕获健康检查失败：{attrs.get('name', name)} 转为 unhealthy。",
                        seen_keys=None,
                        alerts=alerts,
                    )
                elif health_state == "healthy" and key in self._active_anomalies:
                    meta = self._active_anomalies.pop(key)
                    alerts.append(
                        self._build_alert(
                            status="resolved",
                            name=name,
                            alertname="ContainerUnhealthy",
                            severity=meta.get("severity", "critical"),
                            category=meta.get("category", "availability"),
                            summary=f"容器 {name} 健康检查恢复 healthy",
                            desc=f"Docker Events 确认容器 {name} 健康检查已恢复健康。",
                            tier=meta.get("tier", ""),
                            owner=meta.get("owner", ""),
                        )
                    )
        return alerts

    def run_event_stream(
        self, stop_event: threading.Event, on_alerts: Callable[[list[AlertItem]], None]
    ) -> None:
        backoff = 1.0
        while not stop_event.is_set():
            stream = None
            try:
                client = self._get_docker()
                if client is None:
                    if stop_event.wait(backoff):
                        break
                    backoff = min(backoff * 2, 30.0)
                    continue
                stream = client.events(
                    decode=True,
                    since=int(time.time()),
                    filters={"type": "container"},
                )
                self.event_stream_connected = True
                logger.info("Docker Events 实时事件流已连接")
                for ev in stream:
                    if stop_event.is_set():
                        break
                    try:
                        alerts = self.process_event(ev)
                    except Exception as exc:
                        logger.debug("处理 Docker 事件异常: %s", exc)
                        alerts = []
                    if alerts:
                        try:
                            on_alerts(alerts)
                        except Exception as exc:
                            logger.warning("Docker 事件告警投递异常: %s", exc)
                    backoff = 1.0
            except Exception as exc:
                if not stop_event.is_set():
                    logger.warning("Docker Events 流中断（%.1fs 后重连）: %s", backoff, exc)
            finally:
                self.event_stream_connected = False
                if stream is not None and hasattr(stream, "close"):
                    try:
                        stream.close()
                    except Exception:
                        pass
            if stop_event.wait(backoff):
                break
            backoff = min(backoff * 2, 30.0)

    def _check_log_error_storm(
        self, container_obj: Any, name: str, now: float, extra_exclude: re.Pattern[str] | None = None
    ) -> tuple[int, str]:
        """按日志内嵌时间戳推进游标全量增量拉取（单次字节预算截断 + 1s 重叠去重 + 排除正则），在 60s 事件时间窗口内统计错误数。"""
        cursor = self._log_cursor.get(name)
        since_sec = max(0, int((cursor if cursor is not None else (now - 30.0))) - 1)
        window = self._log_error_window.setdefault(name, deque(maxlen=2000))
        while window and (now - window[0][0]) > 60.0:
            window.popleft()

        try:
            raw = container_obj.logs(since=since_sec, timestamps=True)
        except TypeError:
            raw = container_obj.logs(since=since_sec)
        except Exception:
            return len(window), (window[-1][1] if window else "")

        raw_bytes = raw if isinstance(raw, (bytes, bytearray)) else str(raw or "").encode("utf-8", errors="replace")
        raw_text = bytes(raw_bytes).decode("utf-8", errors="replace")

        parsed_lines: list[tuple[float, str]] = []
        for line in raw_text.splitlines():
            if not line.strip():
                continue
            m = LOG_TS_RE.match(line.strip())
            if m:
                ts = parse_docker_timestamp(m.group(1)) or now
                msg = m.group(2)
            else:
                ts = now
                msg = line.strip()
            if cursor is not None and ts < cursor - 1e-6:
                continue
            line_hash = hashlib.sha1(f"{ts:.6f}|{msg}".encode("utf-8")).hexdigest()[:16]
            if cursor is not None and abs(ts - cursor) < 1e-4 and line_hash in self._log_boundary_hashes.get(name, set()):
                continue
            parsed_lines.append((ts, msg))

        parsed_lines.sort(key=lambda x: x[0])
        budget = self.log_max_bytes
        max_processed_ts = cursor or 0.0
        processed_entries: list[tuple[float, str]] = []

        for ts, msg in parsed_lines:
            b_len = len(msg.encode("utf-8", errors="replace")) + 1
            if budget - b_len < 0 and processed_entries:
                break  # 超出单次字节预算：停在当前游标，剩余日志下一轮继续消费，不丢错误
            budget -= b_len
            max_processed_ts = max(max_processed_ts, ts)
            processed_entries.append((ts, msg))

        boundary_hashes: set[str] = set()
        for ts, msg in processed_entries:
            if abs(ts - max_processed_ts) < 1e-4:
                boundary_hashes.add(hashlib.sha1(f"{ts:.6f}|{msg}".encode("utf-8")).hexdigest()[:16])
            if cursor is None and ts < now - 60.0:
                continue
            if self.exclude_re and self.exclude_re.search(msg):
                continue
            if extra_exclude and extra_exclude.search(msg):
                continue
            if LOG_ERROR_LINE_RE.search(msg):
                window.append((ts, msg[:220]))

        self._log_cursor[name] = max(max_processed_ts, (cursor or 0.0))
        self._log_boundary_hashes[name] = boundary_hashes
        while window and (now - window[0][0]) > 60.0:
            window.popleft()
        sample = window[-1][1] if window else ""
        return len(window), sample

    def _probe_container(
        self,
        attrs: dict[str, Any],
        info: dict[str, Any],
        svc_cfg: dict[str, Any],
        shared_nets: set[str],
        host_gw: str | None,
        alerts: list[AlertItem],
        seen_keys: set[str],
        probed_ok_set: set[str],
    ) -> None:
        name = info["container"]
        pr = run_multi_strategy_probe(
            attrs,
            info,
            shared_networks=shared_nets,
            host_gateway_ip=host_gw,
            probe_url=svc_cfg.get("probe_url") or "",
            probe_port=int(svc_cfg.get("probe_port") or 0),
            timeout=2.0,
        )
        strategy = pr["strategy"]

        # 显式 URL 或原生 HEALTHCHECK：整体作为一个探测单元（连续 2 次失败触发）
        if strategy in ("probe_url", "healthcheck"):
            pkey = f"{name}:__{strategy}"
            if pr["ok"]:
                self._probe_fail_streak[pkey] = 0
                self._port_fail_active.pop(name, None)
                probed_ok_set.add(name)
                return
            streak = self._probe_fail_streak.get(pkey, 0) + 1
            self._probe_fail_streak[pkey] = streak
            if streak >= 2:
                primary = pr.get("primary") or {}
                is_5xx = primary.get("status_code") is not None and int(primary["status_code"]) >= 500
                if strategy == "healthcheck":
                    alertname, cat = "ContainerUnhealthy", "availability"
                    summary = f"容器 {name} 健康检查持续异常（unhealthy）"
                elif is_5xx:
                    alertname, cat = "ContainerHttp5xx", "http_5xx"
                    summary = f"容器 {name} 业务接口持续返回 HTTP {primary['status_code']}"
                else:
                    alertname, cat = "ContainerPortUnreachable", "availability"
                    summary = f"容器 {name} 业务探活连续 {streak} 次失败（{strategy}）"
                desc = f"探活策略={strategy}，目标 {primary.get('target', '')}，连续 {streak} 次失败：{primary.get('error', '')}"
                self._port_fail_active[name] = {pkey: {"alertname": alertname, "error": desc}}
                self._emit_or_track(
                    name=name, alertname=alertname, severity="critical", category=cat,
                    summary=summary, desc=desc, seen_keys=seen_keys, alerts=alerts,
                    tier=info.get("tier", ""), owner=svc_cfg.get("owner", ""),
                )
            return

        # 端口级探测：逐端口独立防抖计数，任一端口连续 >= 2 次失败即告警，全部端口恢复才解除
        port_results = pr.get("results") or []
        endpoints = pr.get("endpoints") or []
        if self.registry is not None and hasattr(self.registry, "record_probe_protocol"):
            for r_idx, res in enumerate(port_results):
                ep = endpoints[r_idx] if r_idx < len(endpoints) else {}
                self.registry.record_probe_protocol(str(ep.get("host") or ""), int(ep.get("port") or 0), res)
        failing_now: dict[str, dict[str, Any]] = {}
        seen_streak_keys = set()
        for idx, res in enumerate(port_results):
            ep = endpoints[idx] if idx < len(endpoints) else {"port": 0, "url": res.get("target", "")}
            port_num = int(ep.get("port") or 0)
            pkey = f"{name}:{port_num}"
            seen_streak_keys.add(pkey)
            if res.get("ok"):
                self._probe_fail_streak[pkey] = 0
                continue
            streak = self._probe_fail_streak.get(pkey, 0) + 1
            self._probe_fail_streak[pkey] = streak
            if streak >= 2:
                is_5xx = res.get("status_code") is not None and int(res["status_code"]) >= 500
                alertname = "ContainerHttp5xx" if is_5xx else "ContainerPortUnreachable"
                summary = (
                    f"容器 {name} 端口 {port_num} 业务接口持续返回 HTTP {res.get('status_code')}"
                    if is_5xx
                    else f"容器 {name} 端口 {port_num} 连续 {streak} 次探测失败（疑似假死）"
                )
                desc = f"端口 {port_num} 目标 {res.get('target', '')} 连续 {streak} 次失败：{res.get('error', '')}"
                failing_now[pkey] = {
                    "alertname": alertname,
                    "error": desc,
                    "summary": summary,
                    "category": "http_5xx" if is_5xx else "availability",
                    "port": port_num,
                }

        # 清理该容器不再出现的探测键
        for old_key in list(self._probe_fail_streak.keys()):
            if old_key.startswith(f"{name}:") and old_key not in seen_streak_keys and not old_key.startswith(f"{name}:__"):
                self._probe_fail_streak.pop(old_key, None)

        self._port_fail_active[name] = failing_now
        if all(bool(r.get("ok")) for r in port_results):
            probed_ok_set.add(name)
        if failing_now:
            worst = next(iter(failing_now.values()))
            all_desc = "；".join(v["error"] for v in list(failing_now.values())[:3])
            summary = worst.get("summary") or f"容器 {name} 存在 {len(failing_now)} 个端口持续探测失败"
            alertname = "ContainerHttp5xx" if worst["alertname"] == "ContainerHttp5xx" else "ContainerPortUnreachable"
            cat = "http_5xx" if alertname == "ContainerHttp5xx" else "availability"
            self._emit_or_track(
                name=name, alertname=alertname, severity="critical", category=cat,
                summary=summary, desc=all_desc, seen_keys=seen_keys, alerts=alerts,
                tier=info.get("tier", ""), owner=svc_cfg.get("owner", ""),
            )

    def scan_once(self) -> list[AlertItem]:
        client = self._get_docker()
        if client is None:
            return []

        try:
            raw_containers = client.containers.list(all=True)
        except Exception as exc:
            logger.debug("Docker 巡检列举容器失败: %s", exc)
            return []

        shared_nets, host_gw = get_self_network_context(client)
        now = time.time()
        alerts: list[AlertItem] = []
        seen_anomaly_keys: set[str] = set()
        seen_containers: set[str] = set()
        probed_ok_set: set[str] = set()

        with self._lock:
            for c_obj in raw_containers:
                try:
                    info = inspect_container_summary(c_obj)
                    self._container_images[info["container"]] = info.get("image", "")
                except Exception:
                    continue
                attrs = info.pop("_attrs", {})
                name = info["container"]
                if not name:
                    continue
                seen_containers.add(name)
                svc_cfg = self._resolve_service_cfg(info, attrs)
                tier = svc_cfg.get("tier") or info.get("tier") or ""
                if not svc_cfg.get("managed", True) or tier == TIER_SELF:
                    continue

                status = info["status"]
                running = info["running"]
                oom_killed = info["oom_killed"]
                exit_code = info["exit_code"]
                health = info["health"]
                restart_count = info["restart_count"]
                started_ts = parse_docker_timestamp(info.get("started_at"))
                finished_ts = parse_docker_timestamp(info.get("finished_at"))

                if not self._initialized:
                    if status in ("exited", "dead", "created") and (
                        finished_ts == 0.0 or (now - finished_ts) > 300 or (exit_code == 0 and not oom_killed)
                    ):
                        self._baseline_stopped.add(name)
                        continue
                    if running:
                        self._ever_running.add(name)
                        self._last_restart_count[name] = restart_count
                        self._log_cursor[name] = now
                elif running:
                    self._baseline_stopped.discard(name)
                    self._ever_running.add(name)

                if name in self._baseline_stopped and not running:
                    continue

                hard_fault = False
                if oom_killed:
                    hard_fault = True
                    self._emit_or_track(
                        name=name, alertname="ContainerOOMKilled", severity="critical", category="memory",
                        summary=f"容器 {name} 触发 Linux OOM Killer（ExitCode={exit_code}）",
                        desc=f"Docker 巡检检测到容器 {name} 内存溢出被内核强杀（status={status}, restart_count={restart_count}）。",
                        seen_keys=seen_anomaly_keys, alerts=alerts, tier=tier, owner=svc_cfg.get("owner", ""),
                    )
                elif status == "restarting":
                    hard_fault = True
                    self._emit_or_track(
                        name=name, alertname="ContainerCrashLoop", severity="critical", category="availability",
                        summary=f"容器 {name} 陷入反复崩溃重启（CrashLoop）",
                        desc=f"Docker 巡检检测到容器 {name} 处于 restarting 状态，累计重启 {restart_count} 次。",
                        seen_keys=seen_anomaly_keys, alerts=alerts, tier=tier, owner=svc_cfg.get("owner", ""),
                    )
                elif status in ("exited", "dead") and exit_code != 0:
                    # 人工停机标记豁免，以及“首次见到时早已停止超过 120s 且从未见过运行”的既存停止容器不当作新崩溃
                    if now - self._manual_stop_ts.get(name, 0.0) <= 300.0 or (
                        finished_ts > 0 and (now - finished_ts) > 120.0 and name not in self._ever_running
                    ):
                        self._baseline_stopped.add(name)
                        alerts.extend(self._resolved_events_for_container_locked(name, "已处于人工/历史停机状态"))
                        continue
                    hard_fault = True
                    self._emit_or_track(
                        name=name, alertname="ContainerCrashed", severity="critical", category="availability",
                        summary=f"容器 {name} 异常退出不可用（ExitCode={exit_code}）",
                        desc=f"Docker 巡检检测到容器 {name} 非正常退出（status={status}, exit_code={exit_code}）。",
                        seen_keys=seen_anomaly_keys, alerts=alerts, tier=tier, owner=svc_cfg.get("owner", ""),
                    )
                elif status in ("exited", "dead") and exit_code == 0 and name in self._ever_running and (now - self._manual_stop_ts.get(name, 0.0)) > 120.0:
                    hard_fault = True
                    self._emit_or_track(
                        name=name, alertname="ContainerStoppedUnexpectedly", severity="warning", category="availability",
                        summary=f"业务容器 {name} 退出（ExitCode=0，疑似人工停止或主进程正常结束）",
                        desc=f"Docker 巡检检测到容器 {name} 已停止（ExitCode=0）；为防止误拉起人工已停止服务，仅告警提示不自动拉起。",
                        seen_keys=seen_anomaly_keys, alerts=alerts, tier=tier, owner=svc_cfg.get("owner", ""),
                    )
                elif running and health == "unhealthy":
                    hard_fault = True
                    self._emit_or_track(
                        name=name, alertname="ContainerUnhealthy", severity="critical", category="availability",
                        summary=f"容器 {name} 健康检查持续异常（unhealthy）",
                        desc=f"Docker 巡检检测到容器 {name} 原生 Healthcheck 为 unhealthy。",
                        seen_keys=seen_anomaly_keys, alerts=alerts, tier=tier, owner=svc_cfg.get("owner", ""),
                    )

                prev_rc = self._last_restart_count.get(name, restart_count)
                self._last_restart_count[name] = restart_count
                rc_window = self._restart_events.setdefault(name, deque(maxlen=20))
                while rc_window and (now - rc_window[0]) > 300.0:
                    rc_window.popleft()
                if restart_count > prev_rc:
                    for _ in range(min(restart_count - prev_rc, 5)):
                        rc_window.append(now)
                if len(rc_window) >= 2 and not hard_fault:
                    self._emit_or_track(
                        name=name, alertname="ContainerRestartingFrequently", severity="critical", category="availability",
                        summary=f"容器 {name} 5 分钟内高频重启 {len(rc_window)} 次（重启抖动）",
                        desc=f"容器 {name} 在最近 5 分钟内发生 {len(rc_window)} 次重启（累计 {restart_count} 次），疑似反复闪崩。",
                        seen_keys=seen_anomaly_keys, alerts=alerts, tier=tier, owner=svc_cfg.get("owner", ""),
                    )

                if not running or hard_fault:
                    self._probe_fail_streak = {k: v for k, v in self._probe_fail_streak.items() if not k.startswith(f"{name}:")}
                    self._port_fail_active.pop(name, None)
                    continue

                uptime = (now - started_ts) if started_ts > 0 else 999.0
                if uptime >= self.probe_grace_seconds:
                    if self.enable_port_probe:
                        self._probe_container(attrs, info, svc_cfg, shared_nets, host_gw, alerts, seen_anomaly_keys, probed_ok_set)
                    else:
                        probed_ok_set.add(name)

                if self.enable_log_watch:
                    extra_re = safe_compile_regex(svc_cfg.get("log_exclude"))
                    err_cnt, sample = self._check_log_error_storm(c_obj, name, now, extra_re)
                    if err_cnt >= self.log_error_threshold:
                        self._emit_or_track(
                            name=name, alertname="ContainerLogErrorStorm", severity="warning", category="log_error",
                            summary=f"容器 {name} 60 秒内爆发 {err_cnt} 条高频错误日志",
                            desc=f"增量日志游标巡检在 60s 内捕获 {err_cnt} 条 ERROR/FATAL/5xx 日志，最新示例：{sample}",
                            seen_keys=seen_anomaly_keys, alerts=alerts, tier=tier, owner=svc_cfg.get("owner", ""),
                        )

            # 恢复信号铁律：容器必须已过启动宽限期且本轮完整探活全部通过，才允许解除其历史异常；
            # 启动宽限期/停机中/硬故障中因未执行端口探测而未命中 seen_keys，绝不代表恢复！
            recovered_keys = []
            for key in list(self._active_anomalies.keys()):
                if key in seen_anomaly_keys:
                    continue
                cname = self._active_anomalies[key]["container"]
                if cname in self._baseline_stopped or cname not in probed_ok_set:
                    continue
                recovered_keys.append(key)
            for key in recovered_keys:
                meta = self._active_anomalies.pop(key)
                name = meta["container"]
                alertname = meta["alertname"]
                alerts.append(
                    self._build_alert(
                        status="resolved",
                        name=name,
                        alertname=alertname,
                        severity=meta.get("severity", "critical"),
                        category=meta.get("category", "general"),
                        summary=f"容器 {name} 已恢复正常（{alertname} 已消除）",
                        desc=f"Docker 全维度巡检确认容器 {name} 已从 {alertname} 恢复健康。",
                        tier=meta.get("tier", ""),
                        owner=meta.get("owner", ""),
                    )
                )

            # 清理已删除容器遗留的游标
            for stale_map in (self._log_cursor, self._probe_fail_streak):
                for k in list(stale_map.keys()):
                    base_name = k.split(":", 1)[0]
                    if base_name not in seen_containers:
                        stale_map.pop(k, None)
            self._initialized = True
        return alerts
