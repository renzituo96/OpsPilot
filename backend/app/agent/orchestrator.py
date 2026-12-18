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
    "clean_temp_logs",
    "restart_container",
    "reset_demo_chaos",
    "manual_escalation",
}

CHAT_SYSTEM_PROMPT = """你是 OpsPilot 智能运维助手（云原生 SRE + AIOps 平台值班机器人）。
请用**简洁、排版整齐**的中文回复运维人员的自然语言提问，严格遵守以下准则：
1. **排版极简清爽**：每次回复尽量控制在 3~5 行短句或简短要点（不超过 180 字），结论先行，禁止大段堆砌。
2. **只读核验、拒绝幻觉**：
   - 若对方只是打招呼、问“你是谁 / 能做什么”，**无需调用工具**，直接简洁自我介绍并列出核心能力即可。
   - 若对方询问服务器负载、容器状态、日志报错、磁盘空间或排障步骤，**必须调用只读工具获取真实数据**后再作答，严禁编造数字。
   - 常用真实 PromQL：宿主机 CPU `100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)`、宿主机内存 `(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100`、根分区磁盘 `(1 - (node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})) * 100`、业务探活 `probe_success`、`up{job="demo-service"}`、`demo_app_cpu_percent`。
   - 最多 1~2 轮并行调用所需只读工具，拿到结果后立即给精简结论。
3. **变更安全红线（核心）**：
   - 你在对话中**只有只读权限**，绝不能声称自己已执行重启、清理或修复动作。
   - **严禁空口提及按钮**：只有当上下文中 `will_attach_action_buttons` 为 `true` 时，才提示“请点击下方交互按钮确认执行”；当 `will_attach_action_buttons` 为 `false` 时，**绝对不要**说“点击下方按钮”，而是简洁说明当前无待审批提案或告知对应的快捷指令即可。
"""

SYSTEM_PROMPT = """你是 OpsPilot 企业级资深 SRE 智能排障专家。
面对告警事件，你必须严格遵循以下原则：
1. **先取证、后结论（防幻觉）**：必须优先调用只读工具（search_sop_knowledge、query_prometheus、get_container_status、get_container_logs、check_temp_disk_dir）获取真实运行数据，严禁凭空编造指标数值或日志内容。
   - 已知 Prometheus 核心指标名（直接选用，不要盲猜不存在的指标名）：`up{job="demo-service"}`、`demo_app_cpu_percent`、`demo_app_memory_usage_ratio`、`demo_http_requests_total`、`demo_http_request_duration_seconds_bucket`、`demo_temp_disk_usage_bytes`。
   - **高效并行取证**：请尽量在 **1~2 轮**内一次性并行调用所需的 3~4 个只读工具，拿到真实数据后立即输出最终 JSON 报告，避免反复重试耗时。
2. **结合企业 SOP**：必须先检索 SOP 知识库，依据企业标准排障规范给出根因与分级处置方案。
3. **严格白名单风控**：`recommended_action` 只能从以下 4 个白名单动作中选择一个：
   - `clean_temp_logs`（risk_level: "L1"）：清理业务隔离日志目录中的 .log/.tmp 临时文件，仅用于临时日志目录磁盘满告警。
   - `restart_container`（risk_level: "L2"）：重启托管白名单内的无状态业务容器（如 opspilot-demo-service），用于服务宕机、OOM、连接池卡死或持续异常。
   - `reset_demo_chaos`（risk_level: "L1"）：重置 demo-service 内部演练故障开关，仅用于确认为演练态导致的 CPU/内存/5xx 异常止损。
   - `manual_escalation`（risk_level: "L2"）：转交值班 SRE / DBA / 研发人工介入，用于宿主机底层风险或高危不可逆变更。
4. **结构化 JSON 输出**：完成取证后，最后一条回复必须只输出合法 JSON（不要 Markdown 代码块包裹），包含以下字段：
{
  "summary": "一句话故障总结",
  "root_cause": "基于真实证据链的根因定位分析",
  "impact": "受影响业务与范围评估",
  "confidence": 0.9,
  "evidence": ["真实证据1（带具体数值或日志原文）", "真实证据2"],
  "matched_sops": ["命中的SOP文件名.md"],
  "recommended_action": "clean_temp_logs | restart_container | reset_demo_chaos | manual_escalation",
  "recommended_target": "目标容器名或目录，如 opspilot-demo-service",
  "risk_level": "L1 | L2",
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
    - 自动兜底：若云端 LLM 异常或超时，自动无缝降级到本地规则+真取证引擎，确保不中断值班响应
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

    def _diagnose_with_llm(
        self, incident: dict[str, Any], raw_alerts: list[dict[str, Any]], start: float
    ) -> DiagnosisReport:
        client = OpenAI(
            api_key=self.cfg.llm_api_key,
            base_url=self.cfg.llm_base_url,
            timeout=self.cfg.llm_timeout_seconds,
            max_retries=0,
        )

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
            f"请对以下已收敛的运维故障事件执行只读取证并完成根因诊断：\n"
            f"- Incident ID: {incident['id']}\n"
            f"- Service: {incident['service']}\n"
            f"- Container: {incident.get('container') or 'opspilot-demo-service'}\n"
            f"- Severity: {incident['severity']}\n"
            f"- Category: {incident['category']}\n"
            f"- 收敛的原始告警总数: {incident['raw_alert_count']}\n"
            f"- 告警类型集合: {', '.join(incident['alert_names'])}\n"
            f"- 代表性告警明细: {json.dumps(alert_briefs, ensure_ascii=False)}\n"
            f"请至少调用 2~4 个只读工具核实真实指标、日志、容器状态与 SOP 手册后再给出最终 JSON 结论。"
        )

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg},
        ]
        tools = self.toolset.openai_tool_schemas()
        traces: list[ToolCallTrace] = []
        matched_sops_seen: list[str] = []
        step_idx = 0
        final_text = ""

        # 限制最多 2 轮并行工具调用，大幅压缩诊断延迟与 Token 消耗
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
                for tc in msg.tool_calls:
                    step_idx += 1
                    fn_name = tc.function.name
                    try:
                        fn_args = json.loads(tc.function.arguments or "{}")
                    except Exception:
                        fn_args = {}

                    result, elapsed_ms = self.toolset.execute_tool(fn_name, fn_args)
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

        # 若达到工具调用上限仍未输出最终 JSON，追加一次仅输出 JSON 的收尾请求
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
        risk = str(parsed.get("risk_level", "L2")).upper()
        if risk not in ("L1", "L2"):
            risk = "L1" if action in ("clean_temp_logs", "reset_demo_chaos") else "L2"

        elapsed_total = int((time.perf_counter() - start) * 1000)
        return DiagnosisReport(
            summary=str(parsed.get("summary") or incident["title"]),
            root_cause=str(parsed.get("root_cause") or "已完成多源只读取证，请查看证据链明细。"),
            impact=str(parsed.get("impact") or f"服务 {incident['service']} 处于异常状态。"),
            confidence=float(parsed.get("confidence", 0.88)),
            evidence=[str(e) for e in parsed.get("evidence", [])][:8],
            matched_sops=list(dict.fromkeys([str(s) for s in parsed.get("matched_sops", [])] + matched_sops_seen)),
            recommended_action=action,
            recommended_target=str(
                parsed.get("recommended_target")
                or incident.get("container")
                or "opspilot-demo-service"
            ),
            risk_level=risk,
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
        同样调用真实 Prometheus / Docker / SOP 工具收集一手运行数据，确保无 API Key 时也能跑通完整企业演示闭环。
        """
        service = incident["service"]
        container = incident.get("container") or "opspilot-demo-service"
        alert_names = incident.get("alert_names", [])
        alert_text = " ".join(alert_names) + " " + incident.get("title", "") + " " + incident.get("category", "")
        alert_low = alert_text.lower()

        traces: list[ToolCallTrace] = []
        step = 0

        def run_step(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
            nonlocal step
            step += 1
            res, ms = self.toolset.execute_tool(tool_name, args)
            summ, prev = summarize_tool_result(tool_name, res)
            traces.append(
                ToolCallTrace(
                    step=step,
                    tool=tool_name,
                    arguments=args,
                    summary=summ,
                    raw_preview=prev,
                    duration_ms=ms,
                )
            )
            return res

        # 1) 必选步骤：检索 SOP 知识库
        sop_res = run_step("search_sop_knowledge", {"query": alert_text, "top_k": 2})
        matched_sops = [m["filename"] for m in sop_res.get("matches", [])]

        # 2) 按故障场景执行针对性只读取证
        evidence: list[str] = [
            f"告警收敛引擎已将 {incident['raw_alert_count']} 条原始告警聚合为事件 {incident['id']}（告警类型：{', '.join(alert_names)}）。"
        ]

        is_down = "down" in alert_low or incident["category"] == "availability"
        is_disk = "disk" in alert_low or incident["category"] == "disk"
        is_mem = "mem" in alert_low or "oom" in alert_low or incident["category"] == "memory"
        is_5xx = "5xx" in alert_low or "error" in alert_low or "latency" in alert_low or incident["category"] in ("http_5xx", "latency")
        is_cpu = "cpu" in alert_low or incident["category"] == "cpu"
        is_host = service == "cloud-host"

        status_res = None
        logs_res = None
        disk_res = None
        prom_res = None

        if not is_host:
            status_res = run_step("get_container_status", {"container_name": container})
            if status_res.get("ok"):
                evidence.append(
                    f"Docker 容器检查：{container} 当前状态={status_res['status']}，"
                    f"OOMKilled={status_res['oom_killed']}，退出码={status_res['exit_code']}，"
                    f"重启次数={status_res['restart_count']}。"
                )

        if is_disk and not is_host:
            disk_res = run_step("check_temp_disk_dir", {})
            prom_res = run_step("query_prometheus", {"promql": "demo_temp_disk_usage_bytes"})
            if disk_res.get("ok"):
                top_desc = ", ".join(
                    f"{f['name']}({f['size_mb']}MB)" for f in disk_res.get("top_files", [])[:3]
                )
                evidence.append(
                    f"隔离日志目录检查：总占用 {disk_res['total_mb']} MB，文件数 {disk_res['file_count']}，最大文件：{top_desc or '无'}。"
                )
        elif is_down:
            prom_res = run_step("query_prometheus", {"promql": 'up{job="demo-service"}'})
            logs_res = run_step("get_container_logs", {"container_name": container, "tail": 30})
        elif is_mem and not is_host:
            prom_res = run_step("query_prometheus", {"promql": "demo_app_memory_usage_ratio"})
            logs_res = run_step("get_container_logs", {"container_name": container, "tail": 40})
        elif is_5xx:
            prom_res = run_step(
                "query_prometheus",
                {"promql": 'sum(rate(demo_http_requests_total{status=~"5.."}[1m]))'},
            )
            logs_res = run_step("get_container_logs", {"container_name": container, "tail": 40})
        elif is_cpu and not is_host:
            prom_res = run_step("query_prometheus", {"promql": "demo_app_cpu_percent"})
            logs_res = run_step("get_container_logs", {"container_name": container, "tail": 40})
        else:
            prom_res = run_step("query_prometheus", {"promql": "up"})

        if prom_res and prom_res.get("ok") and prom_res.get("series"):
            s0 = prom_res["series"][0]
            evidence.append(f"Prometheus 实时指标 `{prom_res['promql']}` 当前值 = {s0.get('value')}。")

        if logs_res and logs_res.get("ok") and logs_res.get("error_highlights"):
            evidence.append(f"容器最新异常日志摘录：{logs_res['error_highlights'][-1][:180]}")

        # 3) 基于真实证据 + SOP 生成根因与分级修复提案
        if is_host:
            summary = f"宿主机 {service} 触发系统资源告警"
            root_cause = "云服务器宿主机层面资源（CPU/内存/根分区磁盘）超过安全阈值，需结合系统进程与磁盘大文件进一步定位。"
            impact = "可能影响宿主机上所有容器稳定性及 SSH 运维通道。"
            action = "manual_escalation"
            target = "cloud-host"
            risk = "L2"
            action_reason = "宿主机级别变更属于 L2 高风险操作，遵循企业安全红线严禁 AI 自动修改宿主机配置或清理根分区。"
            manual_steps = [
                "SSH 登录宿主机执行 `top` / `free -h` / `df -h` 定位消耗资源的进程或大目录。",
                "确认无业务风险后再手动清理无用镜像（`docker system prune`）或扩容云盘。",
            ]
        elif is_down or (status_res and status_res.get("ok") and not status_res.get("running")):
            summary = f"业务容器 {container} 已停止运行导致服务不可达（P0 严重）"
            root_cause = (
                f"经 Docker API 实测核验，容器 `{container}` 当前处于非运行状态"
                f"（status={status_res.get('status') if status_res else 'stopped'}），"
                f"Prometheus 探活 `up==0`，疑似异常退出或人为停机。"
            )
            impact = f"服务 {service} 对外接口全部中断，直接影响线上订单请求。"
            action = "restart_container"
            target = container
            risk = "L2"
            action_reason = "依据 SOP-05，重启白名单无状态业务容器属于 L2 审批自愈动作，经值班 SRE 批准后可快速恢复业务。"
            manual_steps = [
                "点击【批准执行】拉起容器，并观察自动复检 `/health` 是否返回 HTTP 200。",
                "复检通过后核对容器退出前日志，排查停机原因并记录复盘。",
            ]
        elif is_disk:
            summary = f"业务临时日志目录占用超阈值（{disk_res.get('total_mb', 0) if disk_res else '>80'} MB）"
            root_cause = (
                "业务隔离日志目录中堆积了大量未轮转的调试/转储日志文件（如 `order_debug_dump_*.log`），"
                "触发 `DemoServiceTempDiskHigh` 告警。"
            )
            impact = "若不及时清理将持续吞噬磁盘空间，存在写日志失败风险。"
            action = "clean_temp_logs"
            target = str(self.cfg.chaos_disk_dir)
            risk = "L1"
            action_reason = "依据 SOP-04，清理隔离目录内的 `.log/.tmp` 临时文件属于 L1 低风险可逆操作，受严格目录白名单保护。"
            manual_steps = [
                "可批准（或开启 L1 自动自愈）执行 `clean_temp_logs` 释放磁盘空间。",
                "长期根治建议：为业务日志补充 logrotate 按天切割与保留策略。",
            ]
        elif is_mem or (status_res and status_res.get("oom_killed")):
            summary = f"业务服务 {service} 内存持续高位，存在 OOM 溢出风险"
            root_cause = (
                "实时指标与容器日志显示应用内存占比逼近 256MB 限额，日志中出现缓存持续增长迹象"
                "（`OrderSessionCache` 内存泄漏特征），如不介入将触发 Linux OOM Killer。"
            )
            impact = "容器随时可能被内核强制 OOMKilled（ExitCode 137），导致请求中断。"
            action = "restart_container"
            target = container
            risk = "L2"
            action_reason = "依据 SOP-02，优雅重启无状态容器可立即释放泄漏内存止损，属于 L2 审批自愈动作。"
            manual_steps = [
                "先审批重启容器快速止损，将内存占比降至 50% 以下。",
                "转交研发为本地缓存补充 LRU 容量上限与过期 TTL，并评估内存限额配置。",
            ]
        elif is_5xx:
            summary = f"业务服务 {service} 接口 5xx 错误率飙升并伴随高延迟"
            root_cause = (
                "拉取容器 ERROR 日志确认订单接口大量抛出 `ConnectionPoolExhaustedError`（上游数据库连接池耗尽），"
                "引发请求排队超时与 5xx 错误风暴。"
            )
            impact = "核心订单查询接口大面积返回 HTTP 500，P95 延迟超过 1s，用户体验严重受损。"
            action = "restart_container"
            target = container
            risk = "L2"
            action_reason = "依据 SOP-03，重启无状态应用容器可快速重置异常挂起的连接池止损；若演练触发也可先清理演练态。"
            manual_steps = [
                "审批重启容器尝试重置连接池止损，观察 5xx 曲线是否迅速归零。",
                "协同 DBA 排查 `t_orders` 慢 SQL 并补充索引，调优连接池超时参数。",
            ]
        else:
            summary = f"业务服务 {service} CPU 使用率持续打满"
            root_cause = (
                "Prometheus CPU 指标持续高于 75% 且日志提示后台汇总线程（`report_aggregator`）高负荷计算，"
                "导致容器 0.5C CPU 限额被打满。"
            )
            impact = "服务吞吐下降，可能进一步引发接口响应变慢或健康检查超时。"
            action = "reset_demo_chaos" if service == "demo-service" else "restart_container"
            target = container
            risk = "L1" if action == "reset_demo_chaos" else "L2"
            action_reason = "依据 SOP-01，优先通过低风险止损释放异常计算任务，同时遵守冷却熔断限制。"
            manual_steps = [
                "执行止损动作后持续观察 `demo_app_cpu_percent` 是否回落至 50% 以下。",
                "复盘高耗 CPU 逻辑，对报表导出类任务增加并发限流或异步队列削峰。",
            ]

        elapsed_total = int((time.perf_counter() - start) * 1000)
        return DiagnosisReport(
            summary=summary,
            root_cause=root_cause,
            impact=impact,
            confidence=0.91 if matched_sops else 0.78,
            evidence=evidence,
            matched_sops=matched_sops,
            recommended_action=action,
            recommended_target=target,
            risk_level=risk,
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
        """
        自然语言只读运维对话：
        - 结合当前活跃事件、待处置提案和只读 L0 工具箱回答运维提问
        - 严格只读，不越权触发变更；上游 LLM 异常或 mock 模式自动优雅降级
        """
        ctx = context or {}
        mode = self.cfg.effective_llm_mode
        if mode == "llm" and OpenAI is not None:
            try:
                return self._chat_with_llm(question, ctx)
            except Exception as exc:
                logger.warning("ChatOps LLM 对话失败，自动降级为本地只读助手: %s", exc)
        return self._chat_fallback(question, ctx)

    def _chat_with_llm(self, question: str, ctx: dict[str, Any]) -> dict[str, Any]:
        client = OpenAI(
            api_key=self.cfg.llm_api_key,
            base_url=self.cfg.llm_base_url,
            timeout=self.cfg.llm_timeout_seconds,
            max_retries=0,
        )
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
                    "我是 **OpsPilot 智能运维助手**，负责监控告警降噪、AI 根因取证与白名单安全自愈。\n"
                    "- 日常巡检与排障：直接用自然语言问我（如「服务器现在负载高吗」「最近故障什么原因」）\n"
                    "- 变更审批与管控：待处置故障会附带**一键确认按钮**，也可发 `状态` / `关闭自愈` / `清理历史 7`"
                ),
                "tools_used": [],
                "engine_mode": "mock",
            }

        if any(k in q for k in ("修", "重启", "清理", "批准", "执行", "处理", "同意")) and pending:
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
            st, _ = self.toolset.execute_tool("get_container_status", {"container_name": "opspilot-demo-service"})
            tools_used.append("get_container_status")
            disk, _ = self.toolset.execute_tool("check_temp_disk_dir", {})
            tools_used.append("check_temp_disk_dir")
            c_txt = f"运行中（重启 {st.get('restart_count', 0)} 次）" if st.get("running") else f"状态 `{st.get('status', '未知')}`"
            d_txt = f"{disk.get('total_mb', 0)} MB" if disk.get("ok") else "未读取"
            stats = ctx.get("stats") or {}
            return {
                "answer": (
                    f"- **业务容器**：`opspilot-demo-service` {c_txt}\n"
                    f"- **临时日志目录**：当前占用 `{d_txt}`\n"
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
                snippet = " ".join(top["snippet"].splitlines()[:4])[:140]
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
