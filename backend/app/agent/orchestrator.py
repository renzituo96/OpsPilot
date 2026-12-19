from concurrent.futures import ThreadPoolExecutor
import json
import logging
import re
import time
from typing import Any

from app.agent.tools import InvestigationToolset, summarize_tool_result
from app.config import Settings
from app.core.metrics import OPSPILOT_DIAGNOSIS_DURATION
from app.models import DiagnosisReport, ToolCallTrace

try:
    from openai import OpenAI
except ImportError:  # pragma: no cover
    OpenAI = None  # type: ignore[assignment]

logger = logging.getLogger("opspilot.agent")

ALLOWED_ACTIONS = {
    "restart_container",
    "manual_escalation",
}

CHAT_SYSTEM_PROMPT = """你是 OpsPilot 智能运维助手（云原生 SRE + AIOps 平台值班机器人）。
请用**简洁、排版整齐**的中文回复运维人员的自然语言提问，严格遵守以下准则：
1. **排版极简清爽**：每次回复尽量控制在 3~5 行短句或简短要点（不超过 180 字），结论先行，禁止大段堆砌。
2. **只读核验、拒绝幻觉**：
   - 若对方只是打招呼、问“你是谁 / 能做什么”，**无需调用工具**，直接简洁自我介绍并列出核心能力即可。
   - 若对方询问服务器负载、容器状态、日志报错、磁盘空间或排障步骤，**必须调用只读工具获取真实数据**后再作答，严禁编造数字。
   - 常用真实 PromQL：宿主机 CPU `100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)`、宿主机内存 `(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100`、根分区磁盘 `(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100`、业务黑盒探活 `probe_success`、`probe_duration_seconds`、容器资源 `container_memory_working_set_bytes{name!=""}`。
   - 最多 1~2 轮并行调用所需只读工具，拿到结果后立即给精简结论。
3. **变更安全红线（核心）**：
   - 你在对话中**只有只读权限**，绝不能声称自己已执行重启、清理或修复动作。
   - **严禁空口提及按钮**：只有当上下文中 `will_attach_action_buttons` 为 `true` 时，才提示“请点击下方交互按钮确认执行”；当 `will_attach_action_buttons` 为 `false` 时，**绝对不要**说“点击下方按钮”，而是简洁说明当前无待审批提案或告知对应的快捷指令即可。
"""

SYSTEM_PROMPT = """你是 OpsPilot 企业级资深 SRE 智能排障专家。
面对告警事件，你必须严格遵循以下原则：
1. **先取证、后结论（防幻觉）**：必须优先调用只读工具（search_sop_knowledge、query_prometheus、get_container_status、get_container_logs）获取真实运行数据，严禁凭空编造指标数值或日志内容。
   - 已知通用 Prometheus 核心指标名（直接选用，不要盲猜不存在的指标名）：`probe_success`、`probe_duration_seconds`、`probe_http_status_code`、`container_cpu_usage_seconds_total`、`container_memory_working_set_bytes`、`container_spec_memory_limit_bytes`、`container_oom_events_total`、`node_cpu_seconds_total`、`node_memory_MemAvailable_bytes`、`node_filesystem_avail_bytes`。
   - **高效并行取证**：请尽量在 **1~2 轮**内一次性并行调用所需的 2~4 个只读工具，拿到真实数据后立即输出最终 JSON 报告，避免反复重试耗时。
2. **结合企业 SOP**：必须先检索 SOP 知识库，依据企业标准排障规范给出根因与分级处置方案。
3. **严格白名单风控**：`recommended_action` 只能从以下 2 个安全白名单动作中选择一个：
   - `restart_container`（risk_level: "L2"）：优雅重启无状态业务容器，用于服务探活失败/宕机、容器 OOM、连接池卡死或持续异常（执行时受 `MANAGED_CONTAINERS` 白名单、冷却期与熔断保护）。
   - `manual_escalation`（risk_level: "L2"）：转交值班 SRE / DBA / 研发人工介入，用于宿主机资源告警、磁盘空间满、有状态数据库/消息队列或代码缺陷等高危不可逆场景。
4. **结构化 JSON 输出**：完成取证后，最后一条回复必须只输出合法 JSON（不要 Markdown 代码块包裹），包含以下字段：
{
  "summary": "一句话故障总结",
  "root_cause": "基于真实证据链的根因定位分析",
  "impact": "受影响业务与范围评估",
  "confidence": 0.9,
  "evidence": ["真实证据1（带具体数值或日志原文）", "真实证据2"],
  "matched_sops": ["命中的SOP文件名.md"],
  "recommended_action": "restart_container | manual_escalation",
  "recommended_target": "目标容器名或宿主机名",
  "risk_level": "L2",
  "action_reason": "推荐该修复动作及风险分级的理由",
  "manual_steps": ["给值班 SRE 的后续人工复核或根治建议1", "建议2"]
}
"""


def _extract_json_block(text: str) -> dict[str, Any] | None:
    text = text.strip()
    try:
        return json.loads(text)
    except Exception:
        pass
    match = re.search(r"\{[\s\S]*\}", text)
    if match:
        try:
            return json.loads(match.group(0))
        except Exception:
            return None
    return None


class DiagnosticAgent:
    """
    OpsPilot AI 排障编排器：
    - llm 模式：由兼容 OpenAI 协议的大模型自主进行多轮 Tool Calling 取证并输出结构化诊断报告
    - mock 模式：同样真实执行只读取证工具，结合真实指标/日志/SOP 产出精准证据链报告（零 API 成本）
    - 自动兜底：若云端 LLM 异常或超时，自动无缝降级到本地真取证引擎，确保不中断值班响应
    """

    def __init__(self, cfg: Settings, toolset: InvestigationToolset):
        self.cfg = cfg
        self.toolset = toolset

    def diagnose(
        self, incident: dict[str, Any], raw_alerts: list[dict[str, Any]]
    ) -> DiagnosisReport:
        start = time.perf_counter()
        mode = self.cfg.effective_llm_mode

        if mode == "llm" and OpenAI is not None:
            try:
                report = self._diagnose_with_llm(incident, raw_alerts, start)
                OPSPILOT_DIAGNOSIS_DURATION.labels(engine_mode="llm").observe(
                    report.diagnosis_duration_ms / 1000.0
                )
                return report
            except Exception as exc:
                logger.warning("LLM 诊断失败，自动降级为本地取证引擎: %s", exc)

        report = self._diagnose_deterministic(incident, raw_alerts, start)
        OPSPILOT_DIAGNOSIS_DURATION.labels(engine_mode="mock").observe(
            report.diagnosis_duration_ms / 1000.0
        )
        return report

    def _create_openai_client(self):
        return OpenAI(
            api_key=self.cfg.llm_api_key,
            base_url=self.cfg.llm_base_url,
            timeout=self.cfg.llm_timeout_seconds,
            max_retries=0,
        )

    def _collect_prefetched_evidence(
        self, incident: dict[str, Any]
    ) -> tuple[list[ToolCallTrace], list[str], dict[str, Any]]:
        """
        并发预采集核心 L0 只读证据（SOP 手册 + 容器状态 + 脱敏日志 + 对应 Prometheus 指标），
        毫秒级汇总供 LLM 首轮直出结论（显著减少串行往返延迟）及 Mock 引擎复用。
        """
        service = incident["service"]
        container = incident.get("container") or ""
        alert_names = incident.get("alert_names", [])
        alert_text = (
            " ".join(alert_names)
            + " "
            + incident.get("title", "")
            + " "
            + incident.get("category", "")
        )
        alert_low = alert_text.lower()

        is_host = service == "cloud-host" or not container
        is_disk = "disk" in alert_low or incident["category"] == "disk"
        is_down = "down" in alert_low or "probe" in alert_low or incident["category"] == "availability"
        is_mem = "mem" in alert_low or "oom" in alert_low or incident["category"] == "memory"
        is_5xx = (
            "5xx" in alert_low
            or "error" in alert_low
            or "latency" in alert_low
            or "slow" in alert_low
            or incident["category"] in ("http_5xx", "latency")
        )

        if is_host and is_disk:
            promql = '(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100'
        elif is_host and is_mem:
            promql = '(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100'
        elif is_host:
            promql = '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)'
        elif is_down:
            promql = f'probe_success{{service="{service}"}}'
        elif is_mem and container:
            promql = f'container_memory_working_set_bytes{{name="{container}"}}'
        elif is_5xx:
            promql = f'probe_duration_seconds{{service="{service}"}}'
        elif container:
            promql = f'rate(container_cpu_usage_seconds_total{{name="{container}"}}[1m])'
        else:
            promql = "up"

        specs: list[tuple[str, str, dict[str, Any]]] = [
            ("sop", "search_sop_knowledge", {"query": alert_text, "top_k": 2}),
        ]
        if container and not is_host:
            specs.append(("status", "get_container_status", {"container_name": container}))
            specs.append(("logs", "get_container_logs", {"container_name": container, "tail": 40}))
        specs.append(("prom", "query_prometheus", {"promql": promql}))

        with ThreadPoolExecutor(max_workers=len(specs)) as pool:
            futs = [
                (slot, tool_name, args, pool.submit(self.toolset.execute_tool, tool_name, args))
                for slot, tool_name, args in specs
            ]
            raw_results = [(slot, tool_name, args, fut.result()) for slot, tool_name, args, fut in futs]

        traces: list[ToolCallTrace] = []
        matched_sops: list[str] = []
        results_by_slot: dict[str, dict[str, Any]] = {}
        prefetched_items: list[dict[str, Any]] = []

        for idx, (slot, tool_name, args, (res, ms)) in enumerate(raw_results, start=1):
            summ, prev = summarize_tool_result(tool_name, res)
            traces.append(
                ToolCallTrace(
                    step=idx,
                    tool=tool_name,
                    arguments=args,
                    summary=summ,
                    raw_preview=prev,
                    duration_ms=ms,
                )
            )
            results_by_slot[slot] = res
            if slot == "sop" and res.get("ok"):
                for m in res.get("matches", []):
                    if m["filename"] not in matched_sops:
                        matched_sops.append(m["filename"])

            compact_res = res
            if slot == "logs" and isinstance(res, dict):
                compact_res = {
                    "ok": res.get("ok"),
                    "container": res.get("container"),
                    "error_highlights": (res.get("error_highlights") or [])[-8:],
                    "logs_tail": str(res.get("logs_tail") or "")[-1200:],
                    "error": res.get("error"),
                }
            elif slot == "sop" and isinstance(res, dict):
                compact_res = {
                    "ok": res.get("ok"),
                    "matches": [
                        {
                            "filename": m.get("filename"),
                            "title": m.get("title"),
                            "excerpt": m.get("excerpt"),
                            "content": str(m.get("content") or "")[:900],
                        }
                        for m in (res.get("matches") or [])[:2]
                    ],
                }
            prefetched_items.append({"tool": tool_name, "arguments": args, "result": compact_res})

        return traces, matched_sops, {
            "flags": {
                "is_host": is_host,
                "is_disk": is_disk,
                "is_down": is_down,
                "is_mem": is_mem,
                "is_5xx": is_5xx,
            },
            "slots": results_by_slot,
            "prefetched_items": prefetched_items,
        }

    def _diagnose_with_llm(
        self, incident: dict[str, Any], raw_alerts: list[dict[str, Any]], start: float
    ) -> DiagnosisReport:
        client = self._create_openai_client()
        traces, matched_sops_seen, bundle = self._collect_prefetched_evidence(incident)
        step_idx = len(traces)

        alert_briefs = [
            {
                "alertname": a["alertname"],
                "severity": a["severity"],
                "summary": a["summary"],
                "description": a["description"],
            }
            for a in raw_alerts[:8]
        ]
        user_msg = (
            f"请对以下已收敛的运维故障事件完成根因诊断并输出纯 JSON 报告：\n"
            f"- Incident ID: {incident['id']}\n"
            f"- Service: {incident['service']}\n"
            f"- Container: {incident.get('container') or '未指定'}\n"
            f"- Severity: {incident['severity']}\n"
            f"- Category: {incident['category']}\n"
            f"- 收敛的原始告警总数: {incident['raw_alert_count']}\n"
            f"- 告警类型集合: {', '.join(incident['alert_names'])}\n"
            f"- 代表性告警明细: {json.dumps(alert_briefs, ensure_ascii=False)}\n\n"
            f"【系统已并发预采集的真实 L0 只读证据（请直接基于以下真实数据作答，严禁编造）】\n"
            f"{json.dumps(bundle['prefetched_items'], ensure_ascii=False)}\n\n"
            f"若上述证据已足够定位根因与推荐动作，请**直接输出最终纯 JSON 诊断报告**（无需重复调用已执行过的工具）；"
            f"仅在确需补充额外 PromQL 指标或其他容器日志时再调用工具。"
        )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ]
        tools = self.toolset.openai_tool_schemas()
        final_text = ""

        for _ in range(2):
            completion = client.chat.completions.create(
                model=self.cfg.llm_model,
                messages=messages,  # type: ignore[arg-type]
                tools=tools,  # type: ignore[arg-type]
                tool_choice="auto",
                temperature=self.cfg.llm_temperature,
            )
            msg = completion.choices[0].message

            if msg.tool_calls:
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
                    except Exception:
                        fn_args = {}
                    parsed_calls.append((tc, tc.function.name, fn_args))

                if len(parsed_calls) > 1:
                    with ThreadPoolExecutor(max_workers=min(4, len(parsed_calls))) as pool:
                        futs = [
                            (tc, fn_name, fn_args, pool.submit(self.toolset.execute_tool, fn_name, fn_args))
                            for tc, fn_name, fn_args in parsed_calls
                        ]
                        exec_results = [
                            (tc, fn_name, fn_args, fut.result()) for tc, fn_name, fn_args, fut in futs
                        ]
                else:
                    exec_results = [
                        (tc, fn_name, fn_args, self.toolset.execute_tool(fn_name, fn_args))
                        for tc, fn_name, fn_args in parsed_calls
                    ]

                for tc, fn_name, fn_args, (result, elapsed_ms) in exec_results:
                    step_idx += 1
                    summary_txt, preview = summarize_tool_result(fn_name, result)
                    traces.append(
                        ToolCallTrace(
                            step=step_idx,
                            tool=fn_name,
                            arguments=fn_args,
                            summary=summary_txt,
                            raw_preview=preview,
                            duration_ms=elapsed_ms,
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
                            "content": json.dumps(result, ensure_ascii=False),
                        }
                    )
            else:
                final_text = msg.content or ""
                break

        if not final_text:
            messages.append(
                {
                    "role": "user",
                    "content": "你已完成取证，请不要再调用工具，直接输出符合上述字段要求的最终纯 JSON 诊断报告。",
                }
            )
            final_comp = client.chat.completions.create(
                model=self.cfg.llm_model,
                messages=messages,  # type: ignore[arg-type]
                temperature=self.cfg.llm_temperature,
            )
            final_text = final_comp.choices[0].message.content or ""

        parsed = _extract_json_block(final_text)
        if not parsed:
            raise ValueError(f"LLM 未返回有效 JSON 结构: {final_text[:200]}")

        action = str(parsed.get("recommended_action", "manual_escalation"))
        if action not in ALLOWED_ACTIONS:
            action = "manual_escalation"

        elapsed_total = int((time.perf_counter() - start) * 1000)
        return DiagnosisReport(
            summary=str(parsed.get("summary") or incident["title"]),
            root_cause=str(parsed.get("root_cause") or "已完成多源只读取证，请查看证据链明细。"),
            impact=str(parsed.get("impact") or f"服务 {incident['service']} 处于异常状态。"),
            confidence=float(max(0.0, min(1.0, float(parsed.get("confidence", 0.85))))),
            evidence=[str(e) for e in parsed.get("evidence", [])][:8],
            matched_sops=list(
                dict.fromkeys([str(s) for s in parsed.get("matched_sops", [])] + matched_sops_seen)
            ),
            recommended_action=action,
            recommended_target=str(
                parsed.get("recommended_target")
                or incident.get("container")
                or incident["service"]
            ),
            risk_level="L2",
            action_reason=str(parsed.get("action_reason") or "依据 SOP 与实时证据推荐该处置动作。"),
            manual_steps=[str(s) for s in parsed.get("manual_steps", [])][:6],
            tool_traces=traces,
            engine_mode="llm",
            model_name=self.cfg.llm_model,
            diagnosis_duration_ms=elapsed_total,
        )

    def _diagnose_deterministic(
        self, incident: dict[str, Any], raw_alerts: list[dict[str, Any]], start: float
    ) -> DiagnosisReport:
        """
        内置零成本智能取证诊断模式（Mock / 兜底引擎）：
        同样并发调用真实 Prometheus / Docker / SOP 只读工具收集一手数据，无 API Key 时亦可完整运行。
        """
        service = incident["service"]
        container = incident.get("container") or ""
        alert_names = incident.get("alert_names", [])

        traces, matched_sops, bundle = self._collect_prefetched_evidence(incident)
        flags = bundle["flags"]
        slots = bundle["slots"]
        is_host = flags["is_host"]
        is_disk = flags["is_disk"]
        is_down = flags["is_down"]
        is_mem = flags["is_mem"]
        is_5xx = flags["is_5xx"]

        status_res = slots.get("status")
        logs_res = slots.get("logs")
        prom_res = slots.get("prom")

        evidence: list[str] = [
            f"告警收敛引擎已将 {incident['raw_alert_count']} 条原始告警聚合为事件 {incident['id']}（告警类型：{', '.join(alert_names)}）。"
        ]
        if status_res and status_res.get("ok"):
            evidence.append(
                f"Docker 容器检查：{container} 状态={status_res['status']}，"
                f"OOMKilled={status_res['oom_killed']}，退出码={status_res['exit_code']}，"
                f"重启次数={status_res['restart_count']}。"
            )

        if prom_res and prom_res.get("ok") and prom_res.get("series"):
            s0 = prom_res["series"][0]
            evidence.append(f"Prometheus 实时指标 `{prom_res['promql']}` 当前值 = {s0.get('value')}。")

        if logs_res and logs_res.get("ok") and logs_res.get("error_highlights"):
            evidence.append(f"容器最新异常日志摘录：{logs_res['error_highlights'][-1][:180]}")

        if is_host or is_disk:
            summary = f"{service} 触发宿主机/磁盘资源告警，需人工核查"
            root_cause = "宿主机 CPU、内存或根分区磁盘使用率超过安全阈值，需结合进程排行、大目录定位与已删未释放文件句柄（lsof +L1）排查。"
            impact = "可能影响宿主机全部容器稳定性与写日志能力。"
            action = "manual_escalation"
            target = container or service
            action_reason = "宿主机与磁盘清理属于高风险操作，严禁 AI 自动删文件或变更系统配置，转交值班 SRE 按 SOP 处理。"
            manual_steps = [
                "登录宿主机执行 `df -h && df -i` 与 `du -xh --max-depth=1 / | sort -hr` 定位空间大户。",
                "若为正在写入的大日志，使用 `truncate -s 0 <文件>` 安全清空（切勿直接 rm 正在写入的文件）。",
            ]
        elif is_down or (status_res and status_res.get("ok") and not status_res.get("running")):
            summary = f"业务容器 {container} 异常不可达（P0 严重）"
            root_cause = (
                f"经核验目标容器 `{container}` 探活失败或已停止运行"
                f"（status={status_res.get('status') if status_res else 'unknown'}），疑似进程崩溃、OOM 退出或配置异常。"
            )
            impact = f"业务服务 {service} 外部探测失败，用户请求可能中断。"
            action = "restart_container"
            target = container
            action_reason = "依据 SOP-05，重启白名单内的无状态容器可快速止损恢复；执行受容器白名单、冷却与熔断保护。"
            manual_steps = [
                "确认该容器为无状态服务后点击确认重启，观察自动健康复检是否通过。",
                "结合 `docker logs --tail 100` 与 `docker inspect` 复盘异常退出原因。",
            ]
        elif is_mem or (status_res and status_res.get("oom_killed")):
            summary = f"业务容器 {container} 内存告警或触发 OOMKilled"
            root_cause = f"容器 `{container}` 内存占用逼近限额或已触发内核 OOM Killer（ExitCode=137），疑似内存泄漏、缓存无界增长或限额偏小。"
            impact = "容器存在被内核强杀反复重启风险，导致线上请求失败。"
            action = "restart_container"
            target = container
            action_reason = "依据 SOP-02，优雅重启无状态容器可立即释放泄漏内存止损；有状态服务请转人工评估。"
            manual_steps = [
                "重启止损后核对 `dmesg -T | grep -i oom` 与应用日志定位内存增长点。",
                "为缓存补充容量上限/TTL 或合理调大容器 `mem_limit`。",
            ]
        elif is_5xx:
            summary = f"业务服务 {service} 接口返回异常或响应超时"
            root_cause = f"外部探测与容器 `{container}` 日志表明接口出现 5xx 错误或延迟超标，常见原因为下游连接池耗尽、慢查询或代码异常。"
            impact = f"服务 {service} 接口可用性或响应时间明显恶化。"
            action = "restart_container"
            target = container
            action_reason = "依据 SOP-03，重启无状态应用容器可尝试快速重置挂起连接池；若为代码/DB 故障请结合日志转人工修复。"
            manual_steps = [
                "检查应用报错日志与下游 DB/Redis 连通性及慢查询。",
                "如近期刚发布变更，优先评估回滚版本。",
            ]
        else:
            summary = f"业务容器 {container} CPU 持续高负载"
            root_cause = f"容器 `{container}` CPU 消耗持续高于阈值，疑似业务热点循环、高并发突增或频繁 GC。"
            impact = "服务吞吐下降，可能进一步引发接口超时。"
            action = "restart_container"
            target = container
            action_reason = "依据 SOP-01，无状态容器出现异常卡死高负载时可通过受控重启快速止损，同时遵守冷却与熔断保护。"
            manual_steps = [
                "执行 `top -H` 或语言级线程栈分析定位高耗 CPU 代码路径。",
                "对重计算任务补充限流、异步队列削峰或水平扩容。",
            ]

        elapsed_total = int((time.perf_counter() - start) * 1000)
        return DiagnosisReport(
            summary=summary,
            root_cause=root_cause,
            impact=impact,
            confidence=0.90 if matched_sops else 0.78,
            evidence=evidence,
            matched_sops=matched_sops,
            recommended_action=action,
            recommended_target=target,
            risk_level="L2",
            action_reason=action_reason,
            manual_steps=manual_steps,
            tool_traces=traces,
            engine_mode="mock",
            model_name="opspilot-deterministic-v1",
            diagnosis_duration_ms=elapsed_total,
        )

    def chat_answer(
        self, question: str, context: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """自然语言只读运维对话：结合实时上下文与只读 L0 工具箱回答提问，严禁越权变更。"""
        ctx = context or {}
        mode = self.cfg.effective_llm_mode
        if mode == "llm" and OpenAI is not None:
            try:
                return self._chat_with_llm(question, ctx)
            except Exception as exc:
                logger.warning("ChatOps LLM 对话失败，自动降级为本地只读助手: %s", exc)
        return self._chat_fallback(question, ctx)

    def _chat_with_llm(self, question: str, ctx: dict[str, Any]) -> dict[str, Any]:
        client = self._create_openai_client()
        ctx_json = json.dumps(ctx, ensure_ascii=False)
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": CHAT_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    f"【当前平台实时上下文】\n{ctx_json}\n\n"
                    f"【值班人员消息】\n{question}"
                ),
            },
        ]
        tools = self.toolset.openai_tool_schemas()
        tools_used: list[str] = []
        answer = ""

        for _ in range(2):
            completion = client.chat.completions.create(
                model=self.cfg.llm_model,
                messages=messages,  # type: ignore[arg-type]
                tools=tools,  # type: ignore[arg-type]
                tool_choice="auto",
                temperature=0.3,
            )
            msg = completion.choices[0].message
            if msg.tool_calls:
                messages.append(
                    {
                        "role": "assistant",
                        "content": msg.content or "",
                        "tool_calls": [tc.model_dump() for tc in msg.tool_calls],
                    }
                )
                for tc in msg.tool_calls:
                    fn_name = tc.function.name
                    if fn_name not in tools_used:
                        tools_used.append(fn_name)
                    try:
                        fn_args = json.loads(tc.function.arguments or "{}")
                    except Exception:
                        fn_args = {}
                    result, _ = self.toolset.execute_tool(fn_name, fn_args)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "content": json.dumps(result, ensure_ascii=False),
                        }
                    )
            else:
                answer = (msg.content or "").strip()
                break

        if not answer:
            messages.append(
                {
                    "role": "user",
                    "content": "请停止调用工具，直接用简洁整齐的中文给出结论（不超过 180 字）。",
                }
            )
            final_comp = client.chat.completions.create(
                model=self.cfg.llm_model,
                messages=messages,  # type: ignore[arg-type]
                temperature=0.3,
            )
            answer = (final_comp.choices[0].message.content or "").strip()

        if not answer:
            raise ValueError("LLM 返回空对话内容")
        return {"answer": answer, "tools_used": tools_used, "engine_mode": "llm"}

    def _chat_fallback(self, question: str, ctx: dict[str, Any]) -> dict[str, Any]:
        q = question.strip().lower()
        pending = ctx.get("pending_proposals") or []
        tools_used: list[str] = []

        if any(k in q for k in ("你是谁", "介绍一下", "能做什么", "干什么", "功能", "是谁")):
            return {
                "answer": (
                    "我是 **OpsPilot 智能运维助手**，负责监控告警降噪、AI 根因取证与白名单容器安全自愈。\n"
                    "- 日常巡检与排障：直接用自然语言问我（如「服务器现在负载高吗」「最近故障什么原因」）\n"
                    "- 变更审批与管控：待处置故障会附带**一键确认按钮**，也可发 `状态` / `关闭自愈` / `清理历史 7`"
                ),
                "tools_used": [],
                "engine_mode": "mock",
            }

        if any(k in q for k in ("修", "重启", "批准", "执行", "处理", "同意")) and pending:
            p = pending[0]
            return {
                "answer": (
                    f"检测到待处置提案 **`{p['id']}`**（动作：`{p['action']}` → `{p['target']}`）。\n"
                    f"为守住生产变更安全红线，对话不直接越权变更；请直接**点击下方按钮确认执行**。"
                ),
                "tools_used": [],
                "engine_mode": "mock",
            }

        if any(k in q for k in ("容器", "状态", "正常", "负载", "cpu", "内存", "磁盘")):
            prom_probe, _ = self.toolset.execute_tool("query_prometheus", {"promql": "probe_success"})
            tools_used.append("query_prometheus")
            probe_cnt = len(prom_probe.get("series") or []) if prom_probe.get("ok") else 0
            target_c = self.cfg.managed_containers[0] if self.cfg.managed_containers else "opspilot-backend"
            st, _ = self.toolset.execute_tool("get_container_status", {"container_name": target_c})
            tools_used.append("get_container_status")
            c_txt = f"运行中（重启 {st.get('restart_count', 0)} 次）" if st.get("running") else f"状态 `{st.get('status', '未知')}`"
            stats = ctx.get("stats") or {}
            return {
                "answer": (
                    f"- **核心容器**：`{target_c}` {c_txt}\n"
                    f"- **黑盒探活目标**：`{probe_cnt}` 个\n"
                    f"- **活跃故障**：`{stats.get('active_incidents', 0)}` 条 ｜ **待审批提案**：`{len(pending)}` 条"
                ),
                "tools_used": tools_used,
                "engine_mode": "mock",
            }

        if any(k in q for k in ("sop", "手册", "排查", "怎么", "如何", "oom", "5xx", "宕机")):
            sop, _ = self.toolset.execute_tool("search_sop_knowledge", {"query": question, "top_k": 2})
            tools_used.append("search_sop_knowledge")
            matches = sop.get("matches") or []
            if matches:
                top = matches[0]
                snippet = " ".join(top["excerpt"].splitlines()[:4])[:140]
                return {
                    "answer": f"命中企业知识库 **`{top['filename']}`**：\n{snippet}...",
                    "tools_used": tools_used,
                    "engine_mode": "mock",
                }

        stats = ctx.get("stats") or {}
        return {
            "answer": (
                f"当前活跃故障 **`{stats.get('active_incidents', 0)}`** 条，待审批提案 **`{len(pending)}`** 条。\n"
                f"你可以直接问我服务器/容器/故障情况，或发 `帮助` 查看快捷指令。"
            ),
            "tools_used": tools_used,
            "engine_mode": "mock",
        }
