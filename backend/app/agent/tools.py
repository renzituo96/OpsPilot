import json
import re
import time
from pathlib import Path
from typing import Any

import httpx

from app.agent.rag import SOPKnowledgeBase
from app.config import Settings

try:
    import docker
except ImportError:  # pragma: no cover
    docker = None  # type: ignore[assignment]


SENSITIVE_PATTERN = re.compile(
    r"(?i)(api[_-]?key|password|passwd|secret|token|authorization)\s*[:=]\s*['\"]?([^\s,'\";]+)"
)


def redact_sensitive(text: str) -> str:
    """对日志中可能出现的密钥、Token、密码自动脱敏，防止泄露给外部大模型。"""
    return SENSITIVE_PATTERN.sub(r"\1=***REDACTED***", text)


class InvestigationToolset:
    """
    L0 严格只读取证工具集（防幻觉核心）：
    所有工具仅读取监控指标、容器元数据、日志、隔离目录和 SOP 知识库，绝不执行任何写操作。
    """

    def __init__(self, cfg: Settings, kb: SOPKnowledgeBase):
        self.cfg = cfg
        self.kb = kb
        self._docker_client = None

    def _get_docker(self):
        if docker is None:
            return None
        if self._docker_client is None:
            try:
                self._docker_client = docker.from_env()
            except Exception:
                return None
        return self._docker_client

    def query_prometheus(self, promql: str) -> dict[str, Any]:
        """执行只读 PromQL 即时查询。"""
        url = f"{self.cfg.prometheus_url}/api/v1/query"
        try:
            with httpx.Client(timeout=6.0) as client:
                resp = client.get(url, params={"query": promql})
                resp.raise_for_status()
                body = resp.json()
            if body.get("status") != "success":
                return {"ok": False, "promql": promql, "error": str(body)}

            results = body.get("data", {}).get("result", [])
            parsed = []
            for item in results[:10]:
                metric = item.get("metric", {})
                val = item.get("value", [None, None])[1]
                parsed.append({"metric": metric, "value": val})
            return {
                "ok": True,
                "promql": promql,
                "count": len(results),
                "series": parsed,
            }
        except Exception as exc:
            return {
                "ok": False,
                "promql": promql,
                "error": f"Prometheus 查询不可达或失败: {exc}",
            }

    def get_container_status(self, container_name: str) -> dict[str, Any]:
        """只读获取 Docker 容器状态、OOMKilled 标记、重启次数、退出码和内存限额。"""
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,80}", container_name):
            return {"ok": False, "error": f"非法容器名称: {container_name}"}

        client = self._get_docker()
        if client is None:
            return {
                "ok": False,
                "container": container_name,
                "error": "Docker Socket 不可用（可能处于本地离线测试模式）",
            }
        try:
            container = client.containers.get(container_name)
            container.reload()
            attrs = container.attrs
            state = attrs.get("State", {})
            host_cfg = attrs.get("HostConfig", {})
            mem_limit = host_cfg.get("Memory", 0) or 0
            return {
                "ok": True,
                "container": container_name,
                "status": state.get("Status", "unknown"),
                "running": bool(state.get("Running", False)),
                "oom_killed": bool(state.get("OOMKilled", False)),
                "exit_code": state.get("ExitCode", 0),
                "restart_count": attrs.get("RestartCount", 0),
                "started_at": state.get("StartedAt", ""),
                "finished_at": state.get("FinishedAt", ""),
                "memory_limit_mb": round(mem_limit / (1024 * 1024), 1) if mem_limit else None,
            }
        except Exception as exc:
            return {
                "ok": False,
                "container": container_name,
                "error": f"获取容器状态失败: {exc}",
            }

    def get_container_logs(self, container_name: str, tail: int = 40) -> dict[str, Any]:
        """只读拉取容器最近 N 行日志并自动脱敏截断。"""
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.\-]{0,80}", container_name):
            return {"ok": False, "error": f"非法容器名称: {container_name}"}
        tail = max(5, min(int(tail), 120))

        client = self._get_docker()
        if client is None:
            return {
                "ok": False,
                "container": container_name,
                "error": "Docker Socket 不可用（可能处于本地离线测试模式）",
            }
        try:
            container = client.containers.get(container_name)
            raw_bytes = container.logs(tail=tail, timestamps=False)
            text = raw_bytes.decode("utf-8", errors="replace")
            redacted = redact_sensitive(text)
            lines = [ln for ln in redacted.splitlines() if ln.strip()]
            error_lines = [
                ln for ln in lines if any(k in ln.upper() for k in ("ERROR", "WARN", "EXCEPTION", "OOM", "TIMEOUT"))
            ]
            # 截断以控制 LLM Token 消耗
            excerpt = "\n".join(lines[-30:])[:2200]
            return {
                "ok": True,
                "container": container_name,
                "total_lines": len(lines),
                "error_line_count": len(error_lines),
                "error_highlights": error_lines[-8:],
                "log_excerpt": excerpt,
            }
        except Exception as exc:
            return {
                "ok": False,
                "container": container_name,
                "error": f"拉取容器日志失败: {exc}",
            }

    def check_temp_disk_dir(self) -> dict[str, Any]:
        """只读检查隔离临时日志目录大小及 Top 大文件。"""
        target_dir = Path(self.cfg.chaos_disk_dir)
        if not target_dir.exists():
            return {
                "ok": True,
                "directory": str(target_dir),
                "total_mb": 0.0,
                "file_count": 0,
                "top_files": [],
            }
        files = []
        total_bytes = 0
        for item in target_dir.rglob("*"):
            if item.is_file():
                try:
                    sz = item.stat().st_size
                    total_bytes += sz
                    files.append({"name": item.name, "size_mb": round(sz / (1024 * 1024), 2)})
                except OSError:
                    pass
        files.sort(key=lambda x: x["size_mb"], reverse=True)
        return {
            "ok": True,
            "directory": str(target_dir),
            "total_mb": round(total_bytes / (1024 * 1024), 2),
            "file_count": len(files),
            "top_files": files[:10],
        }

    def search_sop_knowledge(self, query: str, top_k: int = 2) -> dict[str, Any]:
        """检索企业 SOP-as-Code 知识库，匹配历史排障手册。"""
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
        """统一调度只读工具并统计耗时（毫秒）。"""
        start = time.perf_counter()
        if tool_name == "query_prometheus":
            res = self.query_prometheus(str(arguments.get("promql", "up")))
        elif tool_name == "get_container_status":
            res = self.get_container_status(
                str(arguments.get("container_name", "opspilot-demo-service"))
            )
        elif tool_name == "get_container_logs":
            res = self.get_container_logs(
                str(arguments.get("container_name", "opspilot-demo-service")),
                int(arguments.get("tail", 40)),
            )
        elif tool_name == "check_temp_disk_dir":
            res = self.check_temp_disk_dir()
        elif tool_name == "search_sop_knowledge":
            res = self.search_sop_knowledge(
                str(arguments.get("query", "")),
                int(arguments.get("top_k", 2)),
            )
        else:
            res = {"ok": False, "error": f"未知或未授权工具: {tool_name}"}
        elapsed_ms = int((time.perf_counter() - start) * 1000)
        return res, elapsed_ms

    @staticmethod
    def openai_tool_schemas() -> list[dict[str, Any]]:
        """返回 OpenAI Function Calling 标准只读工具定义。"""
        return [
            {
                "type": "function",
                "function": {
                    "name": "search_sop_knowledge",
                    "description": "检索企业内部 SOP 运维排障知识库，获取同类故障的标准排查步骤与分级处置策略。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "告警名称、故障现象或关键词，例如 'DemoServiceHighErrorRate 5xx 连接池'",
                            },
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
                    "description": "执行只读 PromQL 即时查询，获取 CPU、内存、5xx 错误率、磁盘占用、服务存活(up)等真实监控数值。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "promql": {
                                "type": "string",
                                "description": "合法的 PromQL 查询语句，如 demo_app_cpu_percent 或 up{job='demo-service'}",
                            }
                        },
                        "required": ["promql"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_container_status",
                    "description": "检查目标 Docker 容器的运行状态、是否发生 OOMKilled、退出码、重启次数与内存限额。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "container_name": {
                                "type": "string",
                                "description": "Docker 容器名称，例如 opspilot-demo-service",
                            }
                        },
                        "required": ["container_name"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "get_container_logs",
                    "description": "拉取目标容器最近的脱敏运行日志，定位报错堆栈、慢查询、缓存泄漏或超时线索。",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "container_name": {
                                "type": "string",
                                "description": "Docker 容器名称，例如 opspilot-demo-service",
                            },
                            "tail": {"type": "integer", "default": 40},
                        },
                        "required": ["container_name"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "check_temp_disk_dir",
                    "description": "只读检查业务隔离临时日志目录的磁盘总占用和体积最大的日志文件列表。",
                    "parameters": {"type": "object", "properties": {}},
                },
            },
        ]


def summarize_tool_result(tool_name: str, result: dict[str, Any]) -> tuple[str, str]:
    """为前端可视化证据链生成简洁可读摘要 + 原始片段预览。"""
    preview = json.dumps(result, ensure_ascii=False)[:600]
    if not result.get("ok"):
        return f"调用未获取到数据：{result.get('error', 'unknown')}", preview

    if tool_name == "search_sop_knowledge":
        names = [m["filename"] for m in result.get("matches", [])]
        return f"命中 {len(names)} 篇 SOP 手册：{', '.join(names) or '无'}", preview
    if tool_name == "query_prometheus":
        series = result.get("series", [])
        if not series:
            return f"PromQL `{result.get('promql')}` 返回 0 条序列", preview
        first_val = series[0].get("value")
        return f"PromQL `{result.get('promql')}` 返回 {len(series)} 条序列（首值={first_val}）", preview
    if tool_name == "get_container_status":
        return (
            f"容器 {result.get('container')} 状态={result.get('status')}, "
            f"OOMKilled={result.get('oom_killed')}, ExitCode={result.get('exit_code')}, "
            f"重启={result.get('restart_count')}次",
            preview,
        )
    if tool_name == "get_container_logs":
        return (
            f"拉取 {result.get('total_lines')} 行日志，发现 {result.get('error_line_count')} 行 ERROR/WARN",
            preview,
        )
    if tool_name == "check_temp_disk_dir":
        return (
            f"隔离日志目录占用 {result.get('total_mb')} MB（共 {result.get('file_count')} 个文件）",
            preview,
        )
    return "工具执行完成", preview
