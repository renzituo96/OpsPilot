#!/usr/bin/env bash
# =====================================================================
# OpsPilot SRE 命令行运维工具（全局命令：ops）
# 设计原则：单一原生命令 · 后台自动核销 · 所见即所得
#   1) 只给出唯一透明的原生 Linux/Docker 修复命令，绝无黑盒代执行
#   2) 亲手执行原生命令后，后端巡检器 5~10 秒内自动复检、记审计并闭环算 MTTR
# 用法：ops help
# =====================================================================
set -euo pipefail

export OPSPILOT_URL="${OPSPILOT_URL:-http://127.0.0.1:8000}"
export OPSPILOT_PROJECT_DIR="${OPSPILOT_PROJECT_DIR:-/opt/opspilot}"

exec python3 - "$@" <<'PYEOF'
import datetime
import json
import os
import re
import sys
import unicodedata
import urllib.error
import urllib.request

BASE_URL = os.environ.get("OPSPILOT_URL", "http://127.0.0.1:8000").rstrip("/")
PROJECT_DIR = os.environ.get("OPSPILOT_PROJECT_DIR", "/opt/opspilot").rstrip("/")
USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def bold(t: str) -> str:
    return c(t, "1")


def dim(t: str) -> str:
    return c(t, "2")


def red(t: str) -> str:
    return c(t, "1;31")


def green(t: str) -> str:
    return c(t, "1;32")


def yellow(t: str) -> str:
    return c(t, "1;33")


def cyan(t: str) -> str:
    return c(t, "1;36")


def purple(t: str) -> str:
    return c(t, "1;35")


LINE_EQ = "=" * 70
LINE_DASH = "-" * 70

ACTION_LABELS = {
    "clean_temp_logs": "清理业务隔离临时日志目录",
    "reset_demo_chaos": "重置演示服务内部故障注入态",
    "restart_container": "优雅重启托管白名单容器",
    "manual_escalation": "转交值班 SRE 人工介入处理",
}

STATUS_LABELS = {
    "open": ("待诊断", yellow),
    "diagnosing": ("AI 取证中", purple),
    "awaiting_approval": ("待人工处置", yellow),
    "remediating": ("修复执行中", cyan),
    "resolved": ("已闭环", green),
}


def native_command_for(action: str, target: str) -> str:
    """将 AI 建议动作映射为唯一、透明、可直接复制执行的原生 Linux / Docker 命令。"""
    if action == "clean_temp_logs":
        disk_dir = f"{PROJECT_DIR}/data/chaos_disk"
        return f"rm -f {disk_dir}/*.log {disk_dir}/*.tmp"
    if action == "restart_container":
        container = target or "opspilot-demo-service"
        return f"docker restart {container}"
    if action == "reset_demo_chaos":
        return "curl -X POST http://127.0.0.1:8001/internal/chaos/reset"
    return "top -bn1 | head -n 15 && free -h && df -h / && docker ps -a"


def str_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def wrap_cjk(text: str, max_cols: int = 58, indent: str = "             ") -> str:
    """中英文智能折行：英文单词/文件名/告警名作为整体换行，避免被从中间截断。"""
    cleaned = " ".join(str(text or "-").split())
    if not cleaned:
        return "-"

    # 将连续 ASCII 词组（含文件名、告警名、路径符号）切为不可拆分的 token，中文按单字切分
    tokens = re.findall(r"[A-Za-z0-9_.\-/*:=]+|\s+|.", cleaned)
    lines: list[str] = []
    cur = ""
    cur_w = 0

    for tok in tokens:
        tw = str_width(tok)
        if not cur and tok.isspace():
            continue
        if cur_w + tw <= max_cols:
            cur += tok
            cur_w += tw
        elif tw <= max_cols:
            lines.append(cur.rstrip())
            if tok.isspace():
                cur = ""
                cur_w = 0
            else:
                cur = tok
                cur_w = tw
        else:
            # 单个超长路径/标识超过行宽时才按字符兜底折行
            if cur:
                lines.append(cur.rstrip())
                cur = ""
                cur_w = 0
            for ch in tok:
                cw = str_width(ch)
                if cur_w + cw > max_cols and cur:
                    lines.append(cur)
                    cur = ch
                    cur_w = cw
                else:
                    cur += ch
                    cur_w += cw

    if cur.strip():
        lines.append(cur.rstrip())
    return ("\n" + indent).join(lines) if lines else "-"


def fmt_time(ts: float | None, short: bool = False) -> str:
    if not ts:
        return "-"
    dt = datetime.datetime.fromtimestamp(ts)
    return dt.strftime("%m-%d %H:%M:%S") if short else dt.strftime("%Y-%m-%d %H:%M:%S")


def api(method: str, path: str, body: dict | None = None, timeout: int = 15) -> dict:
    url = f"{BASE_URL}{path}"
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        detail = raw
        try:
            detail = json.loads(raw).get("detail", raw)
        except Exception:
            pass
        print(red(f"[请求被拒绝 HTTP {err.code}] {detail}"))
        sys.exit(1)
    except Exception as err:
        print(red(f"[无法连接 OpsPilot 后端 {BASE_URL}] {err}"))
        sys.exit(1)


def badge_severity(sev: str) -> str:
    s = (sev or "warning").lower()
    if s == "critical":
        return red("[CRITICAL]")
    if s == "warning":
        return yellow("[WARNING]")
    return cyan("[INFO]")


def badge_status(st: str) -> str:
    label, fn = STATUS_LABELS.get(st, (st, dim))
    return fn(label)


def risk_text(level: str) -> str:
    return cyan("L1 低风险") if (level or "").upper() == "L1" else red("L2 高风险需人工")


def cmd_help() -> None:
    print(bold(LINE_EQ))
    print(bold(" OpsPilot SRE 命令行工具（清爽视图 · 单一原生命令 · 自动核销）"))
    print(bold(LINE_EQ))
    rows = [
        ("ops / ops list", "只看当前【活跃/待处置】故障卡片与唯一原生修复命令（告别刷屏）"),
        ("ops history [条数]", "紧凑查看已闭环的历史事件记录（默认最近 10 条）"),
        ("ops show <事件ID>", "查看完整 AI 根因报告与每一步只读取证工具链"),
        ("ops reject <提案ID> [原因]", "【否决 AI 方案】认为 AI 建议不合适时驳回提案，消除提醒并留痕"),
        ("ops resolve <事件ID> [备注]", "【人工兜底结单】压测单或特殊人工单未自动关闭时，手动关单并算 MTTR"),
        ("ops audit [条数|事件ID]", "查看审计日志（默认最近 10 条，支持传 INC-xxx 只看单条故障日志）"),
        ("ops prune <天数>", "安全清理已闭环历史并回收空间（如 ops prune 7，传 0 清全部已闭环）"),
        ("ops diagnose <事件ID>", "对该事件重新执行一次 AI 只读取证诊断"),
        ("ops stats", "查看告警降噪率、MTTR、活跃事件与大模型引擎状态"),
        ("ops auto on|off", "动态开关白名单 AI 自动自愈（默认开启；宿主机/未托管容器始终人工处理）"),
        ("ops kb / ops kb reload", "查看或热重载 knowledge_base/*.md 运维知识库"),
    ]
    for cmd_str, desc in rows:
        print(f"  {cyan(f'{cmd_str:<28}')} {desc}")
    print(dim(LINE_DASH))
    print(bold(" 常见场景快速对照："))
    print("  1. 日常值班排障 : 运行 ops -> 只看活跃故障，复制执行【修复命令】后 5~10 秒自动闭环")
    print("  2. AI 建议不对  : 运行 ops reject <提案ID> \"原因\" -> 否决不合适方案并留审计记录")
    print("  3. 压测/兜底关单: 运行 ops resolve <事件ID> \"备注\" -> 手动结束工单并统计 MTTR")
    print("  4. 日志太多瘦身 : 运行 ops history 看紧凑历史 | ops prune 0 一键清空已闭环旧记录")
    print(bold(LINE_EQ))


def cmd_stats() -> None:
    s = api("GET", "/api/v1/dashboard/stats")
    mttr = f"{s['avg_mttr_seconds']} 秒" if s["avg_mttr_seconds"] is not None else "暂无闭环记录"
    l1_state = green("已开启") if s["auto_remediate_l1"] else yellow("已关闭（原生人工处置）")
    print(bold(LINE_EQ))
    print(bold(" OpsPilot 运行总览"))
    print(bold(LINE_EQ))
    print(f"  AI 排障引擎   : {cyan(s['llm_mode'])} ({s['llm_model']})")
    print(f"  告警收敛降噪  : {green(str(s['noise_reduction_rate']) + '%')}  （已抑制 {s['suppressed_alerts']} / {s['total_firing_alerts']} 条原始告警）")
    print(f"  故障事件统计  : 总计 {s['total_incidents']}  |  活跃 {yellow(str(s['active_incidents']))}  |  已闭环 {green(str(s['resolved_incidents']))}")
    print(f"  修复与核销    : 待处置 {yellow(str(s['pending_approvals']))}  |  L1自动 {s['auto_remediated_count']}  |  人工核销 {s['manual_remediated_count']}")
    print(f"  平均诊断耗时  : {round((s['avg_diagnosis_ms'] or 0) / 1000.0, 1)} 秒")
    print(f"  平均恢复 MTTR : {mttr}")
    print(f"  AI 自动自愈   : {l1_state}  （白名单: {', '.join(s['l1_auto_actions'])}）")
    print(f"  SOP 知识库    : 已索引 {s['kb_doc_count']} 篇 Markdown 手册")
    print(bold(LINE_EQ))


def cmd_list() -> None:
    """默认只展示当前【活跃 / 待处置】故障，历史已闭环记录分流至 ops history，避免刷屏。"""
    items = api("GET", "/api/v1/incidents?active_only=true&limit=20").get("items", [])
    stats = api("GET", "/api/v1/dashboard/stats")
    resolved_cnt = int(stats.get("resolved_incidents") or 0)

    print(bold(LINE_EQ))
    if not items:
        print(green(" OpsPilot 当前活跃故障：0 条 · 系统健康运行中"))
        print(bold(LINE_EQ))
        print("\n  当前没有任何待处置告警！")
        if resolved_cnt > 0:
            print(dim(f"  历史已闭环记录：{resolved_cnt} 条（紧凑查看：ops history | 一键清理：ops prune 0）"))
        print("")
        print(bold(LINE_EQ))
        return

    print(bold(f" OpsPilot 当前活跃故障（共 {len(items)} 条待处置）"))
    print(bold(LINE_EQ))

    for idx, inc in enumerate(items, 1):
        diag = inc.get("diagnosis") or {}
        rems = inc.get("remediations") or []
        rem = rems[0] if rems else None
        st = inc["status"]

        if idx > 1:
            print("\n" + dim(LINE_DASH))
        print(f"\n{bold(inc['id'])}  {badge_severity(inc['severity'])}  {badge_status(st)}")
        print(f"  服务     : {inc['service']}（收敛 {inc['raw_alert_count']} 条告警）  时间 : {fmt_time(inc['created_at'], short=True)}")

        if diag:
            print(f"  AI 诊断  : {wrap_cjk(diag.get('summary') or inc['title'], indent='             ')}")
        elif st == "diagnosing":
            print(f"  AI 诊断  : {purple('AI 正在调用 Prometheus / Docker / SOP 工具只读取证中（约 30~60 秒）...')}")
        else:
            print(f"  事件标题 : {wrap_cjk(inc['title'], indent='             ')}")

        if rem:
            act = rem["action"]
            act_cn = ACTION_LABELS.get(act, act)
            rem_st = rem["status"]
            native_cmd = native_command_for(act, rem["target"])

            if rem_st in ("pending_approval", "blocked_guardrail"):
                print(f"  推荐方案 : [{risk_text(rem['risk_level'])}] {act_cn} ({act})")
                if rem_st == "blocked_guardrail" and rem.get("execution_output"):
                    print(f"  护栏拦截 : {red(wrap_cjk(rem['execution_output'], indent='             '))}")

                print(f"\n  {bold('修复命令')} {dim('（亲手执行后，5~10 秒内后台自动复检、核销并闭环统计 MTTR）')}")
                print(f"    {green(native_cmd)}")

                print(f"\n  {dim('查看完整证据链 :')} ops show {inc['id']}")
                print(f"  {dim('否决 AI 方案   :')} ops reject {rem['id']}   {dim('# 若认为方案不合适，驳回并消警')}")
                print(f"  {dim('手动兜底结单   :')} ops resolve {inc['id']}  {dim('# 仅压测单或未自动关闭时使用')}")
            elif rem_st == "rejected":
                print(f"  处置结果 : {yellow('已驳回 AI 提案')} {dim('(' + rem['id'] + ')')}")
                print(f"  参考命令 : {native_cmd}")
                print(f"  手动结单 : ops resolve {inc['id']}  {dim('# 人工处理完毕后手动关闭事件并算 MTTR')}")
            else:
                print(f"  处置结果 : {red('执行异常')} — {wrap_cjk(rem.get('execution_output') or '', indent='             ')}")
                print(f"  原生修复 : {green(native_cmd)}")
                print(f"  手动结单 : ops resolve {inc['id']}  {dim('# 人工修复完毕后手动关闭事件')}")
        else:
            print(f"  查看进展 : ops show {inc['id']}")

    if resolved_cnt > 0:
        print("\n" + dim(LINE_DASH))
        print(dim(f"  另有 {resolved_cnt} 条历史已闭环事件，查看请运行 ops history | 清理历史请运行 ops prune 0"))
    else:
        print("")
    print(bold(LINE_EQ))


def cmd_history(limit_arg: str | None) -> None:
    """紧凑查看已闭环历史事件（每条仅占 2 行，清爽不刷屏）。"""
    limit = int(limit_arg) if (limit_arg and limit_arg.isdigit()) else 10
    items = api("GET", f"/api/v1/incidents?status=resolved&limit={limit}").get("items", [])
    print(bold(LINE_EQ))
    print(bold(f" OpsPilot 历史已闭环事件（显示最近 {len(items)} 条）"))
    print(bold(LINE_EQ))
    if not items:
        print("\n  暂无历史已闭环记录。\n")
        print(bold(LINE_EQ))
        return

    for inc in items:
        rems = inc.get("remediations") or []
        rem = rems[0] if rems else None
        if rem:
            rem_st = rem.get("status")
            if rem_st == "rejected":
                act_desc = "已驳回 AI 提案 · 人工结单"
            elif rem_st == "succeeded":
                act_cn = ACTION_LABELS.get(rem["action"], rem["action"])
                by = rem.get("approved_by") or ""
                tag = "自动核销" if by == "auto-verify-reconciler" else ("L1自动" if by == "auto-l1-policy" else "已恢复")
                act_desc = f"{act_cn}（{tag}）"
            else:
                act_desc = "人工结单关闭"
        else:
            act_desc = "已自动/人工恢复"
        mttr = f"MTTR: {inc['mttr_seconds']}s" if inc.get("mttr_seconds") else "MTTR: -"
        print(
            f"  {bold(inc['id'])}  {badge_severity(inc['severity'])}  {dim(fmt_time(inc['created_at'], short=True))}  "
            f"{green(mttr)}  ({inc['service']} · 收敛{inc['raw_alert_count']}条)"
        )
        print(f"    {dim('处置:')} {act_desc}  |  {dim('详查:')} ops show {inc['id']}")

    print(dim(LINE_DASH))
    print(dim("  瘦身提示：ops prune 7 清理7天前记录 | ops prune 0 清空全部已闭环历史（保留活跃故障）"))
    print(bold(LINE_EQ))


def cmd_show(inc_id: str | None) -> None:
    if not inc_id:
        items = api("GET", "/api/v1/incidents?limit=1").get("items", [])
        if not items:
            print(yellow("当前暂无故障事件。"))
            return
        inc_id = items[0]["id"]

    data = api("GET", f"/api/v1/incidents/{inc_id}")
    inc = data["incident"]
    d = inc.get("diagnosis")
    rems = data.get("remediations", [])

    print(bold(LINE_EQ))
    print(bold(f" 故障事件详情 : {inc['id']}  ") + badge_severity(inc["severity"]) + "  " + badge_status(inc["status"]))
    print(bold(LINE_EQ))
    print(f"  服务 / 容器 : {inc['service']} / {inc.get('container') or '-'}")
    print(f"  告警收敛    : {inc['raw_alert_count']} 条原始告警 -> {', '.join(inc['alert_names'])}")
    print(f"  时间 / MTTR : {fmt_time(inc['created_at'])}  |  MTTR: {inc.get('mttr_seconds') or '-'} 秒")

    if d:
        print(f"\n{cyan('【1. AI 根因诊断报告】')}")
        print(f"  引擎与耗时  : {d.get('engine_mode')} ({d.get('model_name')}) | {round((d.get('diagnosis_duration_ms') or 0)/1000.0, 1)}s | 置信度 {int((d.get('confidence') or 0)*100)}%")
        print(f"  故障摘要    : {wrap_cjk(d.get('summary'), indent='                ')}")
        print(f"  根因定位    : {wrap_cjk(d.get('root_cause'), indent='                ')}")
        print(f"  业务影响    : {wrap_cjk(d.get('impact'), indent='                ')}")
        print(f"  命中 SOP    : {', '.join(d.get('matched_sops') or []) or '无'}")
        print("  真实证据链  :")
        for i, ev in enumerate(d.get("evidence") or [], 1):
            print(f"    {i}. {wrap_cjk(ev, max_cols=56, indent='       ')}")
        print("  后续根治    :")
        for i, st in enumerate(d.get("manual_steps") or [], 1):
            print(f"    {i}. {wrap_cjk(st, max_cols=56, indent='       ')}")

        traces = d.get("tool_traces") or []
        print(f"\n{cyan(f'【2. L0 只读取证工具链（共调用 {len(traces)} 次）】')}")
        for t in traces:
            args_str = json.dumps(t.get("arguments") or {}, ensure_ascii=False)
            print(f"  Step {t['step']} | {bold(t['tool'])}({dim(args_str)})  [{t['duration_ms']}ms]")
            print(f"         -> {wrap_cjk(t['summary'], max_cols=54, indent='            ')}")
    else:
        print(f"\n{purple('【AI 正在只读取证中，请稍后重试 ops show ' + inc['id'] + '】')}")

    print(f"\n{cyan('【3. 原生修复命令与自动复检闭环】')}")
    if not rems:
        print("  暂无修复提案。")
    for r in rems:
        act = r["action"]
        act_cn = ACTION_LABELS.get(act, act)
        native_cmd = native_command_for(act, r["target"])
        print(f"  提案编号 : {bold(r['id'])}  [{risk_text(r['risk_level'])}]  状态: {r['status']}")
        print(f"  推荐方案 : {act_cn} ({act}) -> {r['target']}")
        print(f"  修复命令 : {green(native_cmd)}")
        if r.get("execution_output"):
            print(f"  核销记录 : {wrap_cjk(r['execution_output'], indent='             ')}")
        if r.get("post_check_detail"):
            print(f"  健康复检 : [{r.get('post_check_status')}] {wrap_cjk(r['post_check_detail'], indent='             ')}")
        if r["status"] in ("pending_approval", "blocked_guardrail"):
            print(dim("  说明     : 亲手执行上方【修复命令】后，5~10 秒内后台自动复检核销并闭环。"))
            print(f"  否决提案 : ops reject {r['id']}   {dim('# 若认为 AI 建议不合适，驳回该提案')}")
            print(f"  手动结单 : ops resolve {inc['id']}  {dim('# 仅压测单或特殊人工单未自动关闭时使用')}")
    print(bold(LINE_EQ))


def cmd_reject(rem_id: str | None, comment: str) -> None:
    if not rem_id:
        print(yellow('用法: ops reject <提案ID> ["驳回原因"]'))
        print(dim("作用: 当你评估认为 AI 推荐的修复方案不合适或时机不对时，驳回该提案并记入审计日志。"))
        sys.exit(1)
    r = api(
        "POST",
        f"/api/v1/remediations/{rem_id}/reject",
        {"operator": "sre-cli", "comment": comment},
    )["remediation"]
    print(bold(LINE_EQ))
    print(yellow(f" [已否决] 修复提案 {r['id']} 已驳回并记入审计日志"))
    print(f"  说明 : {r.get('execution_output')}")
    print(dim(f"  提示 : 如你随后已人工修复完毕，可运行 ops resolve {r['incident_id']} 手动结单。"))
    print(bold(LINE_EQ))


def cmd_diagnose(inc_id: str | None) -> None:
    if not inc_id:
        print(yellow("用法: ops diagnose <事件ID>"))
        sys.exit(1)
    print(purple(f"[OpsPilot] 正在对 {inc_id} 重新执行 AI 只读取证，请稍候..."))
    res = api("POST", f"/api/v1/incidents/{inc_id}/diagnose", timeout=150)
    d = res["incident"]["diagnosis"]
    print(bold(LINE_EQ))
    print(green(f" [重新诊断完成] {inc_id}  耗时 {round((d['diagnosis_duration_ms'] or 0)/1000.0, 1)}s | 工具调用 {len(d['tool_traces'])} 次"))
    print(f"  故障摘要 : {wrap_cjk(d['summary'], indent='             ')}")
    print(f"  推荐方案 : {ACTION_LABELS.get(d['recommended_action'], d['recommended_action'])} ({d['recommended_action']} · {d['risk_level']})")
    print(bold(LINE_EQ))


def cmd_resolve(inc_id: str | None, comment: str) -> None:
    if not inc_id:
        print(yellow('用法: ops resolve <事件ID> ["处理备注"]'))
        print(dim("作用: 手动结单兜底开关——压测模拟单或特殊人工单未自动关闭时，手动关闭事件并统计 MTTR。"))
        sys.exit(1)
    inc = api(
        "POST",
        f"/api/v1/incidents/{inc_id}/resolve",
        {"operator": "sre-cli", "comment": comment},
    )["incident"]
    print(bold(LINE_EQ))
    print(green(f" [已结单] 故障事件 {inc['id']} 已手动闭环，实测 MTTR = {inc.get('mttr_seconds')} 秒"))
    print(bold(LINE_EQ))


def cmd_auto(mode: str | None) -> None:
    if mode not in ("on", "off"):
        p = api("GET", "/api/v1/policy")
        st = green("已开启") if p["auto_remediate_l1"] else yellow("已关闭")
        print(f"当前 AI 自动自愈状态：{st} | 动作白名单：{p['l1_auto_actions']} | 托管容器：{p['managed_containers']} | 冷却：{p['remediation_cooldown_seconds']}s")
        print("切换用法：ops auto on  或  ops auto off")
        return
    p = api("PUT", "/api/v1/policy", {"auto_remediate_l1": mode == "on"})
    st = green("已开启（白名单动作 + 托管无状态容器自动自愈，宿主机/未托管服务始终人工处理）") if p["auto_remediate_l1"] else yellow("已关闭（全部改为原生人工命令执行 + 后台自动核销）")
    print(f"[风控策略已更新] AI 自动自愈：{st}")


def cmd_kb(sub: str | None) -> None:
    if sub == "reload":
        d = api("POST", "/api/v1/knowledge-base/reload")
        print(green(f"[热重载成功] 已重新索引 {d['count']} 篇 SOP 文档：{', '.join(d['files'])}"))
        return
    data = api("GET", "/api/v1/knowledge-base")
    print(bold(LINE_EQ))
    print(bold(f" SOP-as-Code 知识库（共 {len(data['documents'])} 篇）"))
    print(bold(LINE_EQ))
    for doc in data["documents"]:
        print(f"  • {cyan(doc['filename']):<32} [{doc['category']}]  {doc['title']}")
    print(dim("\n  提示：修改 knowledge_base/*.md 后执行 ops kb reload 立即热重载。"))


def cmd_audit(arg: str | None) -> None:
    """支持 ops audit [条数] 或 ops audit <事件ID> 精准过滤单条故障审计日志。"""
    if arg and arg.upper().startswith("INC-"):
        inc_id = arg.upper()
        items = api("GET", f"/api/v1/audit-logs?incident_id={inc_id}&limit=50").get("items", [])
        title = f" 事件 {inc_id} 专属审计时间线（共 {len(items)} 条）"
    else:
        limit = int(arg) if (arg and arg.isdigit()) else 10
        items = api("GET", f"/api/v1/audit-logs?limit={limit}").get("items", [])
        title = f" OpsPilot 安全审计日志（最近 {len(items)} 条）"

    print(bold(LINE_EQ))
    print(bold(title))
    print(bold(LINE_EQ))
    if not items:
        print("  暂无匹配的审计记录。")
        print(bold(LINE_EQ))
        return
    for row in items:
        print(f"  {dim(fmt_time(row['created_at'], short=True))}  {cyan(row.get('incident_id') or '-')}  [{row['actor']} / {row['event_type']}]")
        print(f"    {wrap_cjk(row['detail'], max_cols=60, indent='    ')}")
    print(dim(LINE_DASH))
    print(dim("  提示：支持按事件精准过滤，例如 ops audit <事件ID>"))
    print(bold(LINE_EQ))


def cmd_prune(days_arg: str | None) -> None:
    if not days_arg or not days_arg.isdigit():
        print(yellow("用法: ops prune <保留天数>"))
        print("示例: ops prune 7    # 清理 7 天前的已闭环历史与旧日志（并回收数据库空间）")
        print("      ops prune 0    # 一键清空全部已闭环历史记录（绝不删除活跃故障）")
        sys.exit(1)
    days = int(days_arg)
    res = api("POST", f"/api/v1/maintenance/prune?days={days}")
    print(bold(LINE_EQ))
    print(green(f" [历史清理完成] 保留策略：{days} 天（活跃故障已安全保留）"))
    print(bold(LINE_EQ))
    print(f"  清理已闭环事件 : {res['deleted_incidents']} 条")
    print(f"  清理原始告警   : {res['deleted_raw_alerts']} 条")
    print(f"  清理旧修复提案 : {res['deleted_remediations']} 条")
    print(f"  清理旧审计日志 : {res['deleted_audit_logs']} 条")
    print(dim("  已自动执行 SQLite VACUUM 回收磁盘空间。"))
    print(bold(LINE_EQ))


def main() -> None:
    args = sys.argv[1:]
    cmd = args[0].lower() if args else "list"
    rest = args[1:]

    if cmd in ("help", "-h", "--help"):
        cmd_help()
    elif cmd in ("list", "ls"):
        cmd_list()
    elif cmd in ("history", "his"):
        cmd_history(rest[0] if rest else None)
    elif cmd in ("stats", "st", "status"):
        cmd_stats()
    elif cmd in ("show", "detail"):
        cmd_show(rest[0] if rest else None)
    elif cmd == "reject":
        cmd_reject(rest[0] if rest else None, rest[1] if len(rest) > 1 else "经评估认为该 AI 方案暂不适合执行")
    elif cmd == "diagnose":
        cmd_diagnose(rest[0] if rest else None)
    elif cmd == "resolve":
        cmd_resolve(rest[0] if rest else None, rest[1] if len(rest) > 1 else "人工核验业务已恢复，手动结单")
    elif cmd in ("auto", "l1-auto", "policy"):
        cmd_auto(rest[0].lower() if rest else None)
    elif cmd in ("kb", "sop"):
        cmd_kb(rest[0].lower() if rest else None)
    elif cmd == "kb-reload":
        cmd_kb("reload")
    elif cmd in ("audit", "log", "logs"):
        cmd_audit(rest[0] if rest else None)
    elif cmd in ("prune", "clean"):
        cmd_prune(rest[0] if rest else None)
    else:
        print(red(f"未知命令：{cmd}"))
        cmd_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
PYEOF
