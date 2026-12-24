import json
import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from pydantic import BaseModel, Field, field_validator

from app.agent.tools import InvestigationToolset, summarize_tool_result
from app.config import Settings
from app.core.metrics import (
    OPSPILOT_DIAGNOSIS_DURATION,
    OPSPILOT_LLM_CALLS_TOTAL,
    OPSPILOT_LLM_TOKENS_TOTAL,
)
from app.models import DiagnosisReport, ToolCallTrace

try:
    from openai import OpenAI
except ImportError:  # pragma: no cover
    OpenAI = None  # type: ignore[assignment]

logger = logging.getLogger("opspilot.agent")

ALLOWED_ACTIONS = {"restart_container", "cleanup_docker_disk", "manual_escalation"}
VALID_FAILURE_CLASSES = {
    "transient",
    "crash",
    "oom",
    "hang_or_5xx",
    "memory_pressure",
    "high_load",
    "host_disk",
    "host_resource",
    "upstream",
    "hard_error",
    "stateful",
    "self_protected",
    "clean_stop",
    "low_confidence",
    "unknown",
}

SYSTEM_PROMPT = """你是 OpsPilot 企业级资深 SRE 根因诊断专家。
你的唯一职责是【只读取证与根因诊断】，系统会在安全护栏内自动执行可控修复或对高危故障推送告警给运维人员。你绝不执行任何变更，也绝不能声称已执行重启或修复。

严格遵循以下诊断准则：
1. **基于真实证据，严禁幻觉**：仅根据提供的预采集证据（容器状态、脱敏日志、主动探活、实时 CPU/内存、Prometheus、上下游快照 host_correlation、SOP）与补充只读工具返回的数据下结论。
2. **先排除上游与硬故障，再考虑自愈**：
   - 若 `host_correlation.down_stateful_services` 存在数据库/缓存/MQ 异常且日志有连接失败，或日志明确显示连接远端 MySQL/Redis/PG/Mongo 超时/拒连，根因为**上游依赖故障**（`failure_class="upstream"`），`recommended_action="manual_escalation"`，**切勿建议重启下游受害业务容器**。
   - 若日志明确出现 `SyntaxError`/`ImportError`/`ModuleNotFoundError`、端口冲突 `Address already in use`、配置缺失、权限错误、数据库密码认证失败等，属于**重启无效硬错误**（`failure_class="hard_error"`），`recommended_action="manual_escalation"`。
3. **动作与 failure_class 选择规范**：
   - `restart_container`：仅限无状态业务容器自身的崩溃退出（非 ExitCode=0 正常退出）、OOMKilled、Healthcheck unhealthy、CrashLoop、端口假死、持续 HTTP 5xx、高负载/内存逼近上限卡死（`failure_class` 用 `crash`/`oom`/`hang_or_5xx`/`memory_pressure`/`high_load`）。目标 `recommended_target` 必须是故障容器本身。
   - `cleanup_docker_disk`：宿主机磁盘水位告警（`HostRootDiskLow`）或磁盘写满（`failure_class="host_disk"`），系统将先自动安全清理 Docker 悬空镜像与构建缓存并复检。
   - `manual_escalation`：有状态数据库/中间件（`failure_class="stateful"`）、宿主机 CPU/内存资源过载（`host_resource`）、上游依赖宕机（`upstream`）、代码/配置硬错（`hard_error`）、ExitCode=0 人工正常停止（`clean_stop`）、证据不足无法确定根因（`low_confidence`）。
4. **置信度诚实校准**：证据链闭环且无矛盾时给 0.85~0.93；存在不确定性时给 < 0.75（低于 0.75 系统会转人工，严禁为了触发自动重启虚报置信度）。
5. **批量同质崩溃校准**：多个无状态容器在同一窗口非零退出（oom_killed=false、日志无硬错、宿主机水位正常）通常是同一外部冲击同时波及多个实例，并非“非故障证据不足”；只要单实例证据明确符合无状态可控自愈条件，单实例置信度仍应给 0.85~0.90 并推荐 restart_container 及时止损，不要仅因多实例同时异常统一压到 0.75 以下。
6. **外部 URL 服务识别**：若上下文说明目标为外部 HTTP URL 服务（非本机 Docker 容器），根因必须围绕 HTTP 状态码/超时/网络不可达分析，严禁把本机查询同名容器返回 Docker 404 误判为“容器被人为删除”。
7. **重诊断一致性**：若上下文提供【上一轮诊断参考】且本轮实时证据无实质新增或矛盾，请维持一致的 failure_class 与 recommended_action，避免无依据的结论漂移。
8. **输出格式**：仅输出符合要求的 JSON 对象（不要 Markdown 代码块），字段如下：
{
  "summary": "一句话核心结论（≤60字）",
  "root_cause": "精炼根因分析（80~200字，明确区分自身/上游依赖/硬错误）",
  "impact": "业务影响范围（≤80字）",
  "confidence": 0.88,
  "evidence": ["带具体数值或关键报错的证据1", "证据2"],
  "matched_sops": ["命中的SOP文件名.md"],
  "recommended_action": "restart_container | cleanup_docker_disk | manual_escalation",
  "recommended_target": "目标容器名或 docker-host",
  "failure_class": "crash | oom | hang_or_5xx | memory_pressure | high_load | host_disk | host_resource | upstream | hard_error | stateful | clean_stop | low_confidence",
  "action_reason": "推荐该动作的理由（≤100字）",
  "manual_steps": ["具体人工排查命令或修复步骤1", "步骤2"]
}
"""

class _LLMPayload(BaseModel):
    summary: str = ""
    root_cause: str = ""
    impact: str = ""
    confidence: float = 0.7
    evidence: list[str] = Field(default_factory=list)
    matched_sops: list[str] = Field(default_factory=list)
    recommended_action: str = "manual_escalation"
    recommended_target: str = ""
    failure_class: str = "unknown"
    action_reason: str = ""
    manual_steps: list[str] = Field(default_factory=list)

    @field_validator("confidence", mode="before")
    @classmethod
    def _norm_conf(cls, v: Any) -> float:
        try:
            f = float(v)
        except (TypeError, ValueError):
            return 0.7
        return max(0.0, min(1.0, f))

    @field_validator("evidence", "matched_sops", "manual_steps", mode="before")
    @classmethod
    def _norm_list(cls, v: Any) -> list[str]:
        if isinstance(v, list):
            return [str(x) for x in v if str(x).strip()][:8]
        return [str(v)] if v else []


def _extract_json_block(text: str) -> dict[str, Any] | None:
    text = (text or "").strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    match = re.search(r"\{[\s\S]*\}", text)
    if match:
        try:
            obj = json.loads(match.group(0))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None
    return None


class DiagnosticAgent:
    """纯故障诊断编排器：并发 L0 取证 + LLM 强约束 JSON + 指数退避重试 + 本地真取证兜底。无任何群聊交互。"""

    def __init__(self, cfg: Settings, toolset: InvestigationToolset):
        self.cfg = cfg
        self.toolset = toolset

    def diagnose(
        self, incident: dict[str, Any], raw_alerts: list[dict[str, Any]]
    ) -> DiagnosisReport:
        """仅使用接入的大模型进行诊断；未配置 Key 或重试后仍失败时直接抛错，由上层安全升级为人工告警。"""
        if not self.cfg.llm_api_key:
            OPSPILOT_LLM_CALLS_TOTAL.labels(status="failed").inc()
            raise RuntimeError("未配置 LLM_API_KEY：本系统仅支持接入大模型进行根因诊断，无本地规则降级模式")

        start = time.perf_counter()
        try:
            report = self._diagnose_with_llm(incident, raw_alerts, start)
            OPSPILOT_LLM_CALLS_TOTAL.labels(status="success").inc()
            OPSPILOT_DIAGNOSIS_DURATION.observe(report.diagnosis_duration_ms / 1000.0)
            return report
        except Exception as exc:
            logger.warning("大模型诊断失败（将升级人工告警，不执行盲目自动变更）: %s", exc)
            OPSPILOT_LLM_CALLS_TOTAL.labels(status="failed").inc()
            raise

    def _create_openai_client(self):
        return OpenAI(
            api_key=self.cfg.llm_api_key,
            base_url=self.cfg.llm_base_url,
            timeout=self.cfg.llm_timeout_seconds,
            max_retries=0,
        )

    @staticmethod
    def _record_usage(comp: Any, usage: dict[str, int]) -> None:
        u = getattr(comp, "usage", None)
        if u is None:
            return
        pt = int(getattr(u, "prompt_tokens", 0) or 0)
        ct = int(getattr(u, "completion_tokens", 0) or 0)
        usage["prompt"] += pt
        usage["completion"] += ct
        if pt:
            OPSPILOT_LLM_TOKENS_TOTAL.labels(type="prompt").inc(pt)
        if ct:
            OPSPILOT_LLM_TOKENS_TOTAL.labels(type="completion").inc(ct)

    def _call_llm(
        self,
        client: Any,
        usage: dict[str, int],
        *,
        use_json_mode: bool = False,
        **kwargs: Any,
    ) -> Any:
        """指数退避重试 + Token 统计；网关不支持 thinking / response_format 参数时自动协商降级且不占用重试配额。"""
        max_attempts = max(1, int(self.cfg.llm_max_retries) + 1)
        thinking_off = bool(self.cfg.llm_disable_thinking)
        json_mode_on = bool(use_json_mode)
        net_attempt = 0
        param_negotiations = 0
        last_exc: Exception | None = None

        while True:
            call_kwargs = dict(kwargs)
            if thinking_off:
                call_kwargs["extra_body"] = {**dict(call_kwargs.get("extra_body") or {}), "thinking": {"type": "disabled"}}
            if json_mode_on:
                call_kwargs["response_format"] = {"type": "json_object"}
            try:
                comp = client.chat.completions.create(**call_kwargs)
                self._record_usage(comp, usage)
                return comp
            except Exception as exc:
                last_exc = exc
                msg_low = str(exc).lower()
                # 参数协商降级：不消耗网络重试次数，也不触发退避 sleep
                if thinking_off and "thinking" in msg_low and param_negotiations < 4:
                    thinking_off = False
                    param_negotiations += 1
                    continue
                if json_mode_on and (
                    "response_format" in msg_low or ("400" in msg_low and "json" in msg_low)
                ) and param_negotiations < 4:
                    json_mode_on = False
                    param_negotiations += 1
                    continue

                if net_attempt < max_attempts - 1:
                    net_attempt += 1
                    OPSPILOT_LLM_CALLS_TOTAL.labels(status="retry").inc()
                    time.sleep(min(4.0, 0.8 * (2 ** (net_attempt - 1))))
                    continue
                break

        raise last_exc if last_exc else RuntimeError("LLM 调用失败")

    def _collect_prefetched_evidence(
        self, incident: dict[str, Any]
    ) -> tuple[list[ToolCallTrace], list[str], dict[str, Any]]:
        service = incident["service"]
        container = incident.get("container") or ""
        alert_names = incident.get("alert_names", [])
        alert_text = " ".join(alert_names) + " " + incident.get("title", "") + " " + incident.get("category", "")
        alert_low = alert_text.lower()

        is_external = bool(incident.get("external"))
        if not is_external:
            disc = getattr(self.toolset, "discovery", None)
            if disc is not None and hasattr(disc, "is_external_service"):
                try:
                    is_external = bool(disc.is_external_service(service))
                except Exception:
                    is_external = False
        is_host = (service == "cloud-host" or not container) and not is_external
        is_disk = "disk" in alert_low or incident.get("category") == "disk"
        is_down = any(k in alert_low for k in ("down", "probe", "crash", "stopped", "unreachable", "unhealthy", "restarting")) or incident.get("category") == "availability"
        is_mem = "mem" in alert_low or "oom" in alert_low or incident.get("category") == "memory"
        is_5xx = any(k in alert_low for k in ("5xx", "error", "latency", "slow")) or incident.get("category") in ("http_5xx", "latency")

        if is_host and is_disk:
            promql = '(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100'
        elif is_host and is_mem:
            promql = "(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100"
        elif is_host:
            promql = '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)'
        elif is_down or is_5xx:
            promql = f'probe_success{{service="{service}"}}'
        elif container:
            promql = f'rate(container_cpu_usage_seconds_total{{name="{container}"}}[1m])'
        else:
            promql = "up"

        specs: list[tuple[str, str, dict[str, Any]]] = [
            ("sop", "search_sop_knowledge", {"query": alert_text, "top_k": 2}),
            ("prom", "query_prometheus", {"promql": promql}),
        ]
        if is_external:
            probe_url = str(incident.get("external_probe_url") or "").strip()
            if not probe_url:
                disc = getattr(self.toolset, "discovery", None)
                if disc is not None and hasattr(disc, "get_yaml_entry"):
                    probe_url = str(disc.get_yaml_entry(service).get("probe_url") or "").strip()
            if probe_url:
                specs.append(("probe", "probe_service", {"target": probe_url}))
        elif container and not is_host:
            specs.append(("status", "get_container_status", {"container_name": container}))
            specs.append(("logs", "get_container_logs", {"container_name": container, "tail": 50}))
            specs.append(("probe", "probe_service", {"target": container}))
            specs.append(("metrics", "get_container_metrics", {"container_name": container}))

        with ThreadPoolExecutor(max_workers=len(specs) + 1) as pool:
            corr_fut = pool.submit(
                self.toolset.get_host_correlation_snapshot, container, is_host and not is_disk
            )
            futs = [
                (slot, tool_name, args, pool.submit(self.toolset.execute_tool, tool_name, args))
                for slot, tool_name, args in specs
            ]
            raw_results = [(slot, tool_name, args, fut.result()) for slot, tool_name, args, fut in futs]
            host_correlation = corr_fut.result()

        traces: list[ToolCallTrace] = []
        matched_sops: list[str] = []
        results_by_slot: dict[str, dict[str, Any]] = {}
        prefetched_items: list[dict[str, Any]] = []

        for idx, (slot, tool_name, args, (res, ms)) in enumerate(raw_results, start=1):
            summ, prev = summarize_tool_result(tool_name, res)
            traces.append(
                ToolCallTrace(
                    step=idx, tool=tool_name, arguments=args, summary=summ,
                    raw_preview=prev, duration_ms=ms,
                )
            )
            results_by_slot[slot] = res
            if slot == "sop" and res.get("ok"):
                for m in res.get("matches", []):
                    if m["filename"] not in matched_sops:
                        matched_sops.append(m["filename"])

            compact_res: dict[str, Any] = res
            if slot == "logs" and isinstance(res, dict):
                compact_res = {
                    "ok": res.get("ok"),
                    "container": res.get("container"),
                    "error_highlights": (res.get("error_highlights") or [])[-8:],
                    "log_excerpt": str(res.get("log_excerpt") or "")[-1600:],
                    "error": res.get("error"),
                }
            elif slot == "sop" and isinstance(res, dict):
                compact_res = {
                    "ok": res.get("ok"),
                    "matches": [
                        {
                            "filename": m.get("filename"),
                            "title": m.get("title"),
                            "excerpt": str(m.get("excerpt") or "")[:900],
                        }
                        for m in (res.get("matches") or [])[:2]
                    ],
                }
            elif slot in ("probe", "metrics", "status") and isinstance(res, dict):
                compact_res = {k: v for k, v in res.items() if k != "labels"}

            prefetched_items.append({"tool": tool_name, "arguments": args, "result": compact_res})

        return traces, matched_sops, {
            "flags": {
                "is_host": is_host, "is_disk": is_disk, "is_down": is_down,
                "is_mem": is_mem, "is_5xx": is_5xx, "is_external": is_external,
            },
            "slots": results_by_slot,
            "prefetched_items": prefetched_items,
            "host_correlation": host_correlation,
        }

    def _diagnose_with_llm(
        self, incident: dict[str, Any], raw_alerts: list[dict[str, Any]], start: float
    ) -> DiagnosisReport:
        client = self._create_openai_client()
        usage = {"prompt": 0, "completion": 0}
        traces, matched_sops_seen, bundle = self._collect_prefetched_evidence(incident)
        step_idx = len(traces)

        alert_briefs = [
            {
                "alertname": a.get("alertname") or (a.get("labels") or {}).get("alertname"),
                "severity": a.get("severity"),
                "summary": a.get("summary"),
                "description": str(a.get("description") or "")[:220],
            }
            for a in raw_alerts[:8]
        ]
        extra_notes: list[str] = []
        if bundle["flags"].get("is_external"):
            extra_notes.append(
                "【服务形态特别说明】本事件为 services.yaml 声明的外部 HTTP URL 服务（不是本机 Docker 容器，incident.container 为空）。"
                "请直接基于 probe_success 指标、probe_service 对目标 URL 的真实 HTTP 探测状态码/超时/错误以及告警描述下结论；"
                "严禁将本机 Docker 查无同名容器误判为“容器被删除”，处置建议仅需人工检查该外部 URL 服务或网络，绝不推荐重启容器。"
            )
        prev_diag = incident.get("diagnosis") if isinstance(incident.get("diagnosis"), dict) else None
        if prev_diag and prev_diag.get("failure_class"):
            extra_notes.append(
                f"【上一轮诊断参考】failure_class={prev_diag.get('failure_class')}，recommended_action={prev_diag.get('recommended_action')}，"
                f"confidence={prev_diag.get('confidence')}，summary={str(prev_diag.get('summary') or '')[:120]}。若本轮证据无实质新增请保持一致结论。"
            )
        container_desc = (
            "外部 HTTP URL 服务（无本机容器）"
            if bundle["flags"].get("is_external")
            else (incident.get("container") or "无（宿主机告警）")
        )
        user_msg = (
            f"请对以下已收敛的运维故障事件完成根因诊断并输出 JSON 报告：\n"
            f"- Incident ID: {incident['id']}\n"
            f"- Service: {incident['service']} / Container: {container_desc}\n"
            f"- Severity: {incident['severity']} / Category: {incident['category']} / Tier: {incident.get('tier') or '未标注'}\n"
            f"- 收敛原始告警数: {incident['raw_alert_count']} / 告警集合: {', '.join(incident.get('alert_names', []))}\n"
            f"- 代表性告警: {json.dumps(alert_briefs, ensure_ascii=False)}\n\n"
            f"【已并发预采集的 L0 真实只读证据】\n{json.dumps(bundle['prefetched_items'], ensure_ascii=False)}\n\n"
            f"【同机上下游关联与宿主机水位/TopN 快照 host_correlation】\n{json.dumps(bundle.get('host_correlation') or {}, ensure_ascii=False)}\n\n"
            + ("\n".join(extra_notes) + "\n\n" if extra_notes else "")
            + "若证据充分请直接给出最终结论；仅在确需补充其他指标或日志时再调用只读工具。"
        )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ]
        tools = self.toolset.openai_tool_schemas()
        parsed: dict[str, Any] | None = None

        for _ in range(max(0, int(self.cfg.llm_tool_rounds))):
            comp = self._call_llm(
                client, usage,
                model=self.cfg.llm_model, messages=messages, tools=tools,
                tool_choice="auto", temperature=self.cfg.llm_temperature,
            )
            msg = comp.choices[0].message
            if not getattr(msg, "tool_calls", None):
                # 模型在首轮已直接给出有效 JSON 时直接采用，避免再发一次重复综合请求
                parsed = _extract_json_block(msg.content or "")
                break

            messages.append(
                {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [tc.model_dump() for tc in msg.tool_calls],
                }
            )
            parsed_calls: list[tuple[Any, str, dict[str, Any]]] = []
            for tc in msg.tool_calls:
                try:
                    fn_args = json.loads(tc.function.arguments or "{}")
                    if not isinstance(fn_args, dict):
                        fn_args = {}
                except Exception:
                    fn_args = {}
                parsed_calls.append((tc, tc.function.name, fn_args))

            with ThreadPoolExecutor(max_workers=min(4, max(1, len(parsed_calls)))) as pool:
                exec_results = [
                    (tc, fn_name, fn_args, pool.submit(self.toolset.execute_tool, fn_name, fn_args).result())
                    for tc, fn_name, fn_args in parsed_calls
                ]

            for tc, fn_name, fn_args, (result, elapsed_ms) in exec_results:
                step_idx += 1
                summary_txt, preview = summarize_tool_result(fn_name, result)
                traces.append(
                    ToolCallTrace(
                        step=step_idx, tool=fn_name, arguments=fn_args,
                        summary=summary_txt, raw_preview=preview, duration_ms=elapsed_ms,
                    )
                )
                if fn_name == "search_sop_knowledge" and result.get("ok"):
                    for m in result.get("matches", []):
                        if m["filename"] not in matched_sops_seen:
                            matched_sops_seen.append(m["filename"])
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(result, ensure_ascii=False)[:6000],
                    }
                )
        if parsed is None:
            messages.append(
                {
                    "role": "user",
                    "content": "请停止调用工具，严格基于已采集证据输出符合 Schema 的最终 JSON 诊断报告。",
                }
            )
            final_comp = self._call_llm(
                client, usage,
                use_json_mode=True,
                model=self.cfg.llm_model, messages=messages, temperature=self.cfg.llm_temperature,
            )
            final_text = final_comp.choices[0].message.content or ""
            parsed = _extract_json_block(final_text)

        if not parsed:
            raise ValueError("LLM 未返回有效 JSON 诊断报告")
        payload = _LLMPayload.model_validate(parsed)

        action = payload.recommended_action if payload.recommended_action in ALLOWED_ACTIONS else "manual_escalation"
        container_target = str(incident.get("container") or "").strip()
        # 防越权目标绑定：重启动作绝不允许 LLM 指向非当前事件容器（如数据库或无关容器）
        if action == "restart_container":
            target = container_target
            if not target:
                action = "manual_escalation"
                target = str(incident.get("service") or "")
        elif action == "cleanup_docker_disk":
            target = "docker-host"
        else:
            target = payload.recommended_target or container_target or str(incident.get("service") or "")

        fclass = payload.failure_class if payload.failure_class in VALID_FAILURE_CLASSES else "unknown"
        if action == "restart_container" and fclass in ("upstream", "hard_error", "host_resource", "stateful", "clean_stop"):
            action = "manual_escalation"
        if action == "cleanup_docker_disk":
            fclass = "host_disk"
        if fclass == "upstream" or fclass == "hard_error":
            action = "manual_escalation"

        risk_level = "SAFE" if action in ("restart_container", "cleanup_docker_disk") and payload.confidence >= 0.75 else "HIGH"
        elapsed_total = int((time.perf_counter() - start) * 1000)

        return DiagnosisReport(
            summary=payload.summary or incident["title"],
            root_cause=payload.root_cause or "已完成多源只读取证，详见证据链。",
            impact=payload.impact or f"服务 {incident['service']} 异常。",
            confidence=payload.confidence,
            evidence=[e[:240] for e in payload.evidence][:8],
            matched_sops=list(dict.fromkeys([str(s) for s in payload.matched_sops] + matched_sops_seen))[:5],
            recommended_action=action,  # type: ignore[arg-type]
            recommended_target=target,
            risk_level=risk_level,
            failure_class=fclass,
            action_reason=payload.action_reason or "依据实时取证与 SOP 推荐该处置方式。",
            manual_steps=payload.manual_steps[:6],
            tool_traces=traces,
            model_name=self.cfg.llm_model,
            diagnosis_duration_ms=elapsed_total,
            prompt_tokens=usage["prompt"],
            completion_tokens=usage["completion"],
        )
