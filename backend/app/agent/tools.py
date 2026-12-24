import json
import re
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlparse

import httpx

from app.agent.rag import SOPKnowledgeBase
from app.config import Settings
from app.core.docker_watcher import (
    extract_container_endpoints,
    get_self_network_context,
    inspect_container_summary,
    list_host_containers,
    probe_endpoint,
    run_multi_strategy_probe,
)

try:
    import docker
except ImportError:  # pragma: no cover
    docker = None  # type: ignore[assignment]


SENSITIVE_PATTERN = re.compile(
    r"(?i)(api[_-]?key|password|passwd|secret|token|authorization)\s*[:=]\s*['\"]?([^\s,'\";]+)"
)
NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,80}")


def redact_sensitive(text: str) -> str:
    return SENSITIVE_PATTERN.sub(r"\1=***REDACTED***", text)


class InvestigationToolset:
    """纯 L0 只读取证工具集（零副作用，不含任何变更/审批工具）。"""

    def __init__(
        self,
        cfg: Settings,
        kb: SOPKnowledgeBase,
        docker_client: Any = None,
        discovery: Any = None,
    ):
        self.cfg = cfg
        self.kb = kb
        self._docker_client = docker_client
        self.discovery = discovery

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

    def list_containers(self, include_stopped: bool = True) -> dict[str, Any]:
        client = self._get_docker()
        if client is None:
            return {"ok": False, "error": "Docker Socket 不可用", "containers": []}
        raw = list_host_containers(client, include_stopped=include_stopped)
        compact = []
        for c in raw:
            labels = {}
            owner = c.get("owner") or ""
            tier = c.get("tier") or ""
            if self.discovery is not None:
                sc = self.discovery.resolve_container_config(
                    c["container"], labels=labels, image=c.get("image", "")
                )
                tier = sc["tier"]
                owner = sc["owner"] or owner
            compact.append(
                {
                    "name": c["container"],
                    "image": c["image"],
                    "status": c["status"],
                    "running": c["running"],
                    "health": c["health"] or "none",
                    "oom_killed": c["oom_killed"],
                    "restart_count": c["restart_count"],
                    "tier": tier,
                    "owner": owner,
                    "service_type": c["service_type"],
                }
            )
        return {
            "ok": True,
            "total": len(compact),
            "running_count": sum(1 for c in compact if c["running"]),
            "containers": compact[:40],
        }

    def query_prometheus(self, promql: str) -> dict[str, Any]:
        url = f"{self.cfg.prometheus_url}/api/v1/query"
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(url, params={"query": promql})
                resp.raise_for_status()
                body = resp.json()
            if body.get("status") != "success":
                return {"ok": False, "promql": promql, "error": str(body)[:300]}
            results = body.get("data", {}).get("result", [])
            parsed = []
            for item in results[:10]:
                metric = item.get("metric", {})
                val = item.get("value", [None, None])[1]
                try:
                    val = round(float(val), 4)
                except (TypeError, ValueError):
                    pass
                parsed.append({"metric": metric, "value": val})
            return {"ok": True, "promql": promql, "count": len(results), "series": parsed}
        except Exception as exc:
            return {"ok": False, "promql": promql, "error": f"Prometheus 查询不可达: {exc}"}

    def get_container_status(self, container_name: str) -> dict[str, Any]:
        if not NAME_RE.fullmatch(container_name):
            return {"ok": False, "error": f"非法容器名称: {container_name}"}
        client = self._get_docker()
        if client is None:
            return {"ok": False, "container": container_name, "error": "Docker Socket 不可用"}
        try:
            container = client.containers.get(container_name)
            container.reload()
            info = inspect_container_summary(container)
            info.pop("_attrs", None)
            if self.discovery is not None:
                sc = self.discovery.resolve_container_config(
                    container_name, labels=info.get("labels") or {}, image=info.get("image", "")
                )
                info["tier"] = sc["tier"]
                info["managed"] = sc["managed"]
                info["owner"] = sc["owner"]
                info["service_type"] = (
                    "self" if sc["tier"] == "self" else ("stateful" if sc["tier"] in ("stateful", "critical") else "stateless")
                )
            info.pop("labels", None)
            return info
        except Exception as exc:
            return {"ok": False, "container": container_name, "error": f"获取容器状态失败: {exc}"}

    def get_container_metrics(self, container_name: str) -> dict[str, Any]:
        if not NAME_RE.fullmatch(container_name):
            return {"ok": False, "error": f"非法容器名称: {container_name}"}
        client = self._get_docker()
        if client is None:
            return {"ok": False, "container": container_name, "error": "Docker Socket 不可用"}
        try:
            container = client.containers.get(container_name)
            st = container.stats(stream=False)
            cpu_stats = st.get("cpu_stats") or {}
            pre_cpu = st.get("precpu_stats") or {}
            cpu_delta = (cpu_stats.get("cpu_usage") or {}).get("total_usage", 0) - (
                pre_cpu.get("cpu_usage") or {}
            ).get("total_usage", 0)
            sys_delta = cpu_stats.get("system_cpu_usage", 0) - pre_cpu.get("system_cpu_usage", 0)
            online_cpus = cpu_stats.get("online_cpus") or len(
                (cpu_stats.get("cpu_usage") or {}).get("percpu_usage") or [1]
            )
            cpu_pct = (
                round((cpu_delta / sys_delta) * online_cpus * 100.0, 2)
                if (sys_delta > 0 and cpu_delta >= 0)
                else 0.0
            )
            mem_stats = st.get("memory_stats") or {}
            mem_usage = int(mem_stats.get("usage") or 0)
            mem_limit = int(mem_stats.get("limit") or 0)
            mem_pct = round((mem_usage / mem_limit) * 100.0, 2) if mem_limit > 0 else None
            pids = int((st.get("pids_stats") or {}).get("current") or 0)
            return {
                "ok": True,
                "container": container_name,
                "cpu_percent": cpu_pct,
                "memory_usage_mb": round(mem_usage / (1024 * 1024), 1),
                "memory_limit_mb": round(mem_limit / (1024 * 1024), 1) if mem_limit else None,
                "memory_percent": mem_pct,
                "pids": pids,
            }
        except Exception as exc:
            return {"ok": False, "container": container_name, "error": f"读取容器实时指标失败: {exc}"}

    def probe_service(self, target: str, port: int = 0, path: str = "/") -> dict[str, Any]:
        tgt = (target or "").strip()
        if not tgt:
            return {"ok": False, "error": "缺少探测目标 target"}

        if tgt.startswith(("http://", "https://")):
            parsed = urlparse(tgt)
            scheme = parsed.scheme.lower()
            host = parsed.hostname or ""
            p = parsed.port or (443 if scheme == "https" else 80)
            req_path = parsed.path or "/"
            if parsed.query:
                req_path = f"{req_path}?{parsed.query}"
            return probe_endpoint(host=host, port=int(p), scheme=scheme, path=req_path, timeout=3.0)

        client = self._get_docker()
        if client is None:
            return {"ok": False, "target": tgt, "error": "Docker Socket 不可用"}
        try:
            c_obj = client.containers.get(tgt)
            c_obj.reload()
            info = inspect_container_summary(c_obj)
            attrs = info.pop("_attrs", {})
            shared_nets, host_gw = get_self_network_context(client)
            svc_cfg = self.discovery.resolve_container_config(
                tgt, labels=info.get("labels") or {}, image=info.get("image", "")
            ) if self.discovery is not None else {"probe_url": "", "probe_port": 0}
            yaml_purl = svc_cfg.get("probe_url") or ""
            yaml_pport = int(port or svc_cfg.get("probe_port") or 0)
            if path and path != "/":
                # 显式传入 path 时优先探测该 URL
                endpoints = extract_container_endpoints(
                    attrs,
                    service_type=info["service_type"],
                    tier=info.get("tier", ""),
                    shared_networks=shared_nets,
                    host_gateway_ip=host_gw,
                    probe_url=yaml_purl,
                    probe_port=yaml_pport,
                )
                for ep in endpoints:
                    if ep["port"] == (port or ep["port"]):
                        scheme = "http" if ep["scheme"] in ("http", "https") else "http"
                        return probe_endpoint(
                            host=ep["host"], port=ep["port"], scheme=scheme, path=path, timeout=3.0,
                            http_fallback_tcp=not ep.get("explicit", False),
                        )
            pr = run_multi_strategy_probe(
                attrs,
                info,
                shared_networks=shared_nets,
                host_gateway_ip=host_gw,
                probe_url=yaml_purl,
                probe_port=yaml_pport,
                timeout=3.0,
            )
            primary = pr.get("primary") or {}
            return {
                "ok": bool(pr.get("ok")),
                "target": primary.get("target", tgt),
                "protocol": primary.get("protocol", ""),
                "status_code": primary.get("status_code"),
                "latency_ms": primary.get("latency_ms"),
                "error": primary.get("error", ""),
                "strategy": pr.get("strategy"),
            }
        except Exception as exc:
            return {"ok": False, "target": tgt, "error": f"探测容器 `{tgt}` 失败: {exc}"}

    def _topn_containers_fallback(self, limit: int = 5) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        client = self._get_docker()
        if client is None:
            return [], []
        names = [
            c["container"]
            for c in list_host_containers(client, include_stopped=False)
            if c["service_type"] != "self"
        ][:15]
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(self.get_container_metrics, names))
        valid = [r for r in results if r.get("ok")]
        top_mem = sorted(valid, key=lambda r: r.get("memory_usage_mb") or 0, reverse=True)[:limit]
        top_cpu = sorted(valid, key=lambda r: r.get("cpu_percent") or 0, reverse=True)[:limit]
        return (
            [{"name": r["container"], "memory_mb": r.get("memory_usage_mb")} for r in top_mem],
            [{"name": r["container"], "cpu_percent": r.get("cpu_percent")} for r in top_cpu],
        )

    def get_host_correlation_snapshot(
        self, exclude_container: str = "", include_topn: bool = False
    ) -> dict[str, Any]:
        snapshot: dict[str, Any] = {
            "other_abnormal_containers": [],
            "down_stateful_services": [],
            "host_root_disk": {},
            "host_cpu_percent": None,
            "host_memory_percent": None,
        }
        try:
            du = shutil.disk_usage("/")
            snapshot["host_root_disk"] = {
                "used_percent": round((du.used / du.total) * 100.0, 1) if du.total else 0.0,
                "free_gb": round(du.free / (1024 ** 3), 2),
                "source": "local-mount",
            }
        except Exception:
            pass

        # 并发执行 PromQL 查询（避免 Prometheus 不可达时串行超时累加拖慢诊断），优先采用 Node Exporter 宿主机真实指标
        prom_queries = {
            "disk": '(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100',
            "mem": "(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100",
            "cpu": '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)',
        }
        if include_topn:
            prom_queries["top_mem"] = 'topk(5, container_memory_working_set_bytes{name!=""})'
            prom_queries["top_cpu"] = 'topk(5, rate(container_cpu_usage_seconds_total{name!=""}[1m]))'

        with ThreadPoolExecutor(max_workers=len(prom_queries)) as p_pool:
            fut_map = {k: p_pool.submit(self.query_prometheus, q) for k, q in prom_queries.items()}
            prom_results = {k: f.result() for k, f in fut_map.items()}

        node_disk_q = prom_results["disk"]
        if node_disk_q.get("ok") and node_disk_q.get("series"):
            try:
                pct = float(node_disk_q["series"][0]["value"])
                snapshot["host_root_disk"] = {**snapshot.get("host_root_disk", {}), "used_percent": round(pct, 1), "source": "node-exporter"}
            except (TypeError, ValueError):
                pass

        mem_q = prom_results["mem"]
        if mem_q.get("ok") and mem_q.get("series"):
            try:
                snapshot["host_memory_percent"] = round(float(mem_q["series"][0]["value"]), 1)
            except (TypeError, ValueError):
                pass
        cpu_q = prom_results["cpu"]
        if cpu_q.get("ok") and cpu_q.get("series"):
            try:
                snapshot["host_cpu_percent"] = round(float(cpu_q["series"][0]["value"]), 1)
            except (TypeError, ValueError):
                pass

        client = self._get_docker()
        if client is not None:
            for c in list_host_containers(client, include_stopped=True):
                cname = c["container"]
                if cname == exclude_container or c["service_type"] == "self":
                    continue
                is_bad = (not c["running"]) or c["oom_killed"] or c["health"] == "unhealthy"
                if is_bad:
                    tier = c.get("tier") or ("stateful" if c["service_type"] == "stateful" else "stateless")
                    brief = {
                        "name": cname,
                        "tier": tier,
                        "service_type": "stateful" if tier in ("stateful", "critical") else tier,
                        "image": c["image"],
                        "status": c["status"],
                        "health": c["health"] or "none",
                        "oom_killed": c["oom_killed"],
                    }
                    snapshot["other_abnormal_containers"].append(brief)
                    if brief["service_type"] == "stateful":
                        snapshot["down_stateful_services"].append(brief)

        if include_topn:
            top_mem_res = prom_results["top_mem"]
            top_cpu_res = prom_results["top_cpu"]
            if top_mem_res.get("ok") and top_mem_res.get("series"):
                snapshot["top_memory_containers"] = [
                    {
                        "name": (s.get("metric") or {}).get("name") or (s.get("metric") or {}).get("container"),
                        "memory_mb": round(float(s.get("value") or 0) / (1024 * 1024), 1),
                    }
                    for s in top_mem_res["series"][:5]
                ]
            else:
                tm, _ = self._topn_containers_fallback()
                snapshot["top_memory_containers"] = tm

            if top_cpu_res.get("ok") and top_cpu_res.get("series"):
                snapshot["top_cpu_containers"] = [
                    {
                        "name": (s.get("metric") or {}).get("name") or (s.get("metric") or {}).get("container"),
                        "cpu_cores": round(float(s.get("value") or 0), 3),
                    }
                    for s in top_cpu_res["series"][:5]
                ]
            else:
                _, tc = self._topn_containers_fallback()
                snapshot["top_cpu_containers"] = tc
        return snapshot

    def get_container_logs(self, container_name: str, tail: int = 40) -> dict[str, Any]:
        if not NAME_RE.fullmatch(container_name):
            return {"ok": False, "error": f"非法容器名称: {container_name}"}
        tail = max(5, min(int(tail), 120))
        client = self._get_docker()
        if client is None:
            return {"ok": False, "container": container_name, "error": "Docker Socket 不可用"}
        try:
            container = client.containers.get(container_name)
            raw_bytes = container.logs(tail=tail, timestamps=False)
            text = raw_bytes.decode("utf-8", errors="replace") if isinstance(raw_bytes, (bytes, bytearray)) else str(raw_bytes)
            redacted = redact_sensitive(text)
            lines = [ln for ln in redacted.splitlines() if ln.strip()]
            error_lines = [
                ln for ln in lines
                if any(k in ln.upper() for k in ("ERROR", "WARN", "EXCEPTION", "OOM", "TIMEOUT", "FATAL", "TRACE"))
            ]
            excerpt = "\n".join(lines[-30:])[:2400]
            return {
                "ok": True,
                "container": container_name,
                "total_lines": len(lines),
                "error_line_count": len(error_lines),
                "error_highlights": error_lines[-8:],
                "log_excerpt": excerpt,
            }
        except Exception as exc:
            return {"ok": False, "container": container_name, "error": f"拉取容器日志失败: {exc}"}

    def search_sop_knowledge(self, query: str, top_k: int = 2) -> dict[str, Any]:
        hits = self.kb.search(query=query, top_k=max(1, min(int(top_k), 4)))
        return {
            "ok": True,
            "query": query,
            "hit_count": len(hits),
            "matches": [
                {
                    "filename": h["filename"],
                    "title": h["title"],
                    "category": h["category"],
                    "score": h["score"],
                    "excerpt": h["content"][:1400],
                }
                for h in hits
            ],
        }

    def execute_tool(self, tool_name: str, arguments: dict[str, Any]) -> tuple[dict[str, Any], int]:
        start = time.perf_counter()
        args = arguments or {}
        if tool_name == "list_containers":
            res = self.list_containers(bool(args.get("include_stopped", True)))
        elif tool_name == "query_prometheus":
            res = self.query_prometheus(str(args.get("promql", "up")))
        elif tool_name == "get_container_status":
            res = self.get_container_status(str(args.get("container_name", "")))
        elif tool_name == "get_container_metrics":
            res = self.get_container_metrics(str(args.get("container_name", "")))
        elif tool_name == "probe_service":
            res = self.probe_service(
                str(args.get("target", "")),
                int(args.get("port", 0) or 0),
                str(args.get("path", "/") or "/"),
            )
        elif tool_name == "get_container_logs":
            res = self.get_container_logs(
                str(args.get("container_name", "")),
                int(args.get("tail", 40)),
            )
        elif tool_name == "search_sop_knowledge":
            res = self.search_sop_knowledge(
                str(args.get("query", "")),
                int(args.get("top_k", 2)),
            )
        else:
            res = {"ok": False, "error": f"未知或未授权的只读工具: {tool_name}"}
        return res, int((time.perf_counter() - start) * 1000)

    @staticmethod
    def openai_tool_schemas() -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "list_containers",
                    "description": "只读列出宿主机 Docker 容器状态、健康检查与业务分级（tier）。",
                    "parameters": {
                        "type": "object",
                        "properties": {"include_stopped": {"type": "boolean", "default": True}},
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "search_sop_knowledge",
                    "description": "检索企业 SOP 运维排障知识库，获取同类故障标准处置步骤。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {"type": "string", "description": "告警名称或故障关键词"},
                            "top_k": {"type": "integer", "default": 2},
                        },
                        "required": ["query"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "query_prometheus",
                    "description": "只读 PromQL 即时查询（容器资源、Blackbox 探活、宿主机水位指标）。",
                    "parameters": {
                        "type": "object",
                        "properties": {"promql": {"type": "string"}},
                        "required": ["promql"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_container_status",
                    "description": "只读检查目标 Docker 容器运行态、tier、OOMKilled、退出码与重启次数。",
                    "parameters": {
                        "type": "object",
                        "properties": {"container_name": {"type": "string"}},
                        "required": ["container_name"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_container_metrics",
                    "description": "只读读取目标容器实时 CPU%、内存用量/限额占比与进程数。",
                    "parameters": {
                        "type": "object",
                        "properties": {"container_name": {"type": "string"}},
                        "required": ["container_name"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "probe_service",
                    "description": "只读主动探测目标容器端口或 HTTP URL 连通性与状态码。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "target": {"type": "string", "description": "容器名或完整 URL"},
                            "port": {"type": "integer", "default": 0},
                            "path": {"type": "string", "default": "/"},
                        },
                        "required": ["target"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_container_logs",
                    "description": "只读拉取目标容器脱敏日志，定位报错堆栈、超时或配置硬错。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "container_name": {"type": "string"},
                            "tail": {"type": "integer", "default": 40},
                        },
                        "required": ["container_name"],
                    },
                },
            },
        ]


def summarize_tool_result(tool_name: str, result: dict[str, Any]) -> tuple[str, str]:
    preview = json.dumps(result, ensure_ascii=False)[:600]
    if not result.get("ok"):
        return f"调用未获取到数据：{result.get('error', 'unknown')}", preview

    if tool_name == "list_containers":
        return f"发现 {result.get('total', 0)} 个容器（运行中 {result.get('running_count', 0)} 个）", preview
    if tool_name == "search_sop_knowledge":
        names = [m["filename"] for m in result.get("matches", [])]
        return f"命中 {len(names)} 篇 SOP 手册：{', '.join(names) or '无'}", preview
    if tool_name == "query_prometheus":
        series = result.get("series", [])
        first_val = series[0].get("value") if series else None
        return f"PromQL 返回 {len(series)} 条序列（首值={first_val}）", preview
    if tool_name == "get_container_status":
        return (
            f"容器 {result.get('container')} [{result.get('tier') or result.get('service_type')}] "
            f"状态={result.get('status')}, OOM={result.get('oom_killed')}, ExitCode={result.get('exit_code')}, 重启={result.get('restart_count')}次",
            preview,
        )
    if tool_name == "get_container_metrics":
        return (
            f"容器 {result.get('container')} CPU={result.get('cpu_percent')}%, 内存={result.get('memory_usage_mb')}MB ({result.get('memory_percent')}%)",
            preview,
        )
    if tool_name == "probe_service":
        st_txt = f"HTTP {result.get('status_code')}" if result.get("status_code") else "TCP/Health"
        state = "通过" if result.get("ok") else "失败"
        return f"主动探活 {result.get('target')} {state}（{st_txt}, {result.get('latency_ms')}ms）", preview
    if tool_name == "get_container_logs":
        return f"拉取 {result.get('total_lines')} 行日志，错误相关 {result.get('error_line_count')} 行", preview
    return "工具执行完成", preview
