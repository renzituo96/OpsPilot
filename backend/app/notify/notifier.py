import base64
import hashlib
import hmac
import logging
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from app.agent.tools import redact_sensitive
from app.config import Settings
from app.core.risk import LEVEL_LABELS, classify_alert_level
from app.db.database import Database
from app.models import DiagnosisReport

logger = logging.getLogger("opspilot.notify")


def clip_text(text: Any, limit: int = 400) -> str:
    s = str(text or "").strip()
    if len(s) <= limit:
        return s
    cut = s[:limit]
    for sep in ("。", "；", "！\n", ".\n"):
        idx = cut.rfind(sep)
        if idx >= limit // 2:
            return cut[: idx + 1]
    return cut.rstrip() + "…"


def safe_md(text: Any, limit: int = 240) -> str:
    """发送前二次脱敏并收敛长度；飞书 lark_md 不渲染反引号，统一剔除避免裸露 ` 字符。"""
    return clip_text(redact_sensitive(str(text or "")), limit).replace("`", "")


def fmt_time(ts: Any) -> str:
    try:
        val = float(ts)
        if val > 0:
            return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(val))
    except Exception:
        pass
    return "-"


def human_duration(seconds: float) -> str:
    s = max(0, int(round(seconds)))
    if s < 60:
        return f"{s} 秒"
    m, sec = divmod(s, 60)
    if m < 60:
        return f"{m} 分 {sec} 秒"
    h, m = divmod(m, 60)
    return f"{h} 小时 {m} 分"


def mttr_display(seconds: Any) -> str:
    try:
        s = float(seconds)
        if s >= 0:
            base = f"{s:.1f}s"
            return f"{base}（{human_duration(s)}）" if s >= 60 else base
    except Exception:
        pass
    return "-"


def native_command_for(action: str, target: str) -> str:
    if action == "cleanup_docker_disk":
        return "df -h && docker system df && du -xh --max-depth=1 / 2>/dev/null | sort -hr | head -n 15"
    if action == "restart_container":
        return f"docker inspect {target} && docker logs --tail 100 {target}"
    tgt = (target or "").strip()
    if not tgt or tgt.lower() in ("cloud-host", "docker-host", "host"):
        return "top -bn1 | head -n 20 && free -m && df -h && docker stats --no-stream"
    return f"docker logs --tail 100 {tgt} && docker inspect {tgt}"


def feishu_sign(timestamp: str, secret: str) -> str:
    string_to_sign = f"{timestamp}\n{secret}"
    digest = hmac.new(string_to_sign.encode("utf-8"), digestmod=hashlib.sha256).digest()
    return base64.b64encode(digest).decode("utf-8")


def dingtalk_signed_url(url: str, secret: str) -> str:
    if not secret:
        return url
    ts = str(int(round(time.time() * 1000)))
    sign_str = f"{ts}\n{secret}"
    digest = hmac.new(secret.encode("utf-8"), sign_str.encode("utf-8"), hashlib.sha256).digest()
    sign = base64.b64encode(digest).decode("utf-8")
    parsed = urlparse(url)
    q = dict(parse_qsl(parsed.query))
    q["timestamp"] = ts
    q["sign"] = sign
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, urlencode(q), parsed.fragment))


def build_feishu_webhook_card(
    title: str,
    body_md: str = "",
    color: str = "blue",
    *,
    fields: list[tuple[str, str]] | None = None,
    footer: str = "",
    blocks: list[str] | None = None,
) -> dict[str, Any]:
    """纯展示飞书卡片：仅 div/hr/note 基础排版组件，严格不含 button/actions 交互回调。"""
    elements: list[dict[str, Any]] = []
    rendered_blocks = list(blocks or [])
    if fields:
        rendered_blocks.insert(0, "\n".join(f"**{k}**：{v}" for k, v in fields))
    if body_md.strip():
        rendered_blocks.append(body_md)

    clean_blocks = [b for b in rendered_blocks if b and b.strip()]
    for idx, block in enumerate(clean_blocks):
        if idx > 0:
            elements.append({"tag": "hr"})
        elements.append({"tag": "div", "text": {"tag": "lark_md", "content": block}})

    if footer:
        if clean_blocks:
            elements.append({"tag": "hr"})
        elements.append({"tag": "note", "elements": [{"tag": "plain_text", "content": safe_md(footer, 180)}]})

    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "template": color,
            "title": {"tag": "plain_text", "content": safe_md(title, 80)},
        },
        "elements": elements,
    }


FAILURE_CLASS_CN = {
    "crash": "进程异常退出",
    "oom": "内存溢出 (OOM)",
    "hang_or_5xx": "服务假死 / HTTP 5xx",
    "memory_pressure": "内存水位持续偏高",
    "high_load": "高负载卡死",
    "host_disk": "宿主机磁盘水位不足",
    "host_resource": "宿主机 CPU/内存过载",
    "upstream": "上游依赖故障",
    "hard_error": "代码/配置/依赖硬错误",
    "stateful": "有状态服务异常",
    "stateful_or_critical": "有状态/核心服务异常",
    "clean_stop": "进程正常退出 (ExitCode=0)",
    "low_confidence": "根因置信度不足",
    "llm_diagnosis_failed": "大模型诊断失败（安全兜底）",
    "external_service": "外部 URL 服务异常",
    "self_protected": "系统自保护红线拦截",
    "manual_escalation": "策略配置为人工处置",
}

ACTION_CN = {
    "restart_container": "优雅重启/拉起容器",
    "start_container": "拉起已停止容器",
    "cleanup_docker_disk": "清理悬空镜像与构建缓存",
}


class Notifier:
    """
    企业级单向通知中心（统一一个飞书群，分级着色与克制触达、精简卡片排版）：
    - P1 紧急：🔴 红卡，按配置 @ 值班人/@all
    - P2 重要：🟠 橙卡，绝不 @all（仅 @ 指定 open_ids）
    - P3 关注：🟡 黄卡，不 @ 人
    - 🟢 自愈 / ✅ 恢复：绿卡，不 @ 人
    保留核心字段：发生时间/持续时长(或MTTR)/事件编号/业务服务/负责人 + 根因结论/置信度/定位说明 + AI处置结果 + 证据Top3 + 处置建议
    纯展示卡片（零按钮、零反引号裸露、全文本二次脱敏）
    """

    def __init__(self, cfg: Settings, db: Database | None = None):
        self.cfg = cfg
        self.db = db

    def _post_json(self, url: str, payload: dict[str, Any], channel: str) -> bool:
        for attempt in range(2):
            try:
                with httpx.Client(timeout=6.0) as client:
                    resp = client.post(url, json=payload)
                    resp.raise_for_status()
                    try:
                        data = resp.json()
                    except Exception:
                        data = {}
                    if isinstance(data, dict):
                        code = data.get("code", data.get("errcode", data.get("StatusCode", 0)))
                        if code not in (0, None, "0"):
                            logger.warning("%s Webhook 业务拒绝 (code=%s): %s", channel, code, data)
                            return False
                return True
            except Exception as exc:
                if attempt == 0:
                    time.sleep(0.5)
                    continue
                logger.warning("%s Webhook 推送失败: %s", channel, exc)
        return False

    def _mentions_text(self, policy: str) -> str:
        parts: list[str] = []
        oncall_ids = [str(oid).strip() for oid in self.cfg.feishu_oncall_open_ids if str(oid).strip()]
        if policy == "p1":
            for oid in oncall_ids:
                parts.append(f'<at user_id="{oid}">值班人</at>')
            if self.cfg.feishu_alert_at_all:
                parts.append('<at user_id="all">值班同学</at>')
            return " ".join(parts)
        if policy == "p2":
            for oid in oncall_ids:
                parts.append(f'<at user_id="{oid}">值班人</at>')
            return " ".join(parts)
        return ""

    def _dispatch(
        self,
        card: dict[str, Any],
        *,
        plain_title: str,
        plain_md: str,
        mention_policy: str,
        level_label: str,
    ) -> bool:
        ok_feishu = False
        sent_aux = 0
        feishu_url = (self.cfg.feishu_webhook or "").strip()
        if feishu_url:
            body: dict[str, Any] = {"msg_type": "interactive", "card": card}
            if self.cfg.feishu_webhook_secret:
                ts = str(int(time.time()))
                body["timestamp"] = ts
                body["sign"] = feishu_sign(ts, self.cfg.feishu_webhook_secret)
            ok_feishu = self._post_json(feishu_url, body, "feishu")

        if self.cfg.dingtalk_webhook:
            if self._post_json(dingtalk_signed_url(self.cfg.dingtalk_webhook, self.cfg.dingtalk_secret), {"msgtype": "markdown", "markdown": {"title": plain_title, "text": plain_md}}, "dingtalk"):
                sent_aux += 1
        if self.cfg.wecom_webhook:
            if self._post_json(self.cfg.wecom_webhook, {"msgtype": "markdown", "markdown": {"content": plain_md}}, "wecom"):
                sent_aux += 1
        if self.cfg.generic_webhook:
            if self._post_json(self.cfg.generic_webhook, {"title": plain_title, "content": plain_md, "level": level_label}, "generic"):
                sent_aux += 1

        if self.db is not None:
            try:
                if ok_feishu or sent_aux:
                    self.db.add_audit_log(
                        actor="notifier",
                        event_type="notification_sent",
                        detail=f"[{level_label}] {plain_title} (feishu={ok_feishu}, aux={sent_aux}, mention={mention_policy})",
                    )
                else:
                    self.db.add_audit_log(
                        actor="notifier",
                        event_type="notification_failed",
                        detail=f"[{level_label}] 通知推送未成功（feishu={ok_feishu}, aux={sent_aux}）：{plain_title}",
                    )
            except Exception:
                pass
        return ok_feishu or sent_aux > 0

    # --- 精简卡片区块构造（严格只保留用户指定的核心字段，零反引号） ---

    @staticmethod
    def _meta_block(
        time_label: str,
        ts: Any,
        dur_label: str,
        dur_text: str,
        incident: dict[str, Any],
    ) -> str:
        return (
            f"**{time_label}**：{fmt_time(ts)}　｜　**{dur_label}**：{dur_text}\n"
            f"**事件编号**：{safe_md(incident.get('id') or '-', 40)}　｜　**业务服务**：{safe_md(incident.get('service') or '-', 50)}\n"
            f"**归属团队/负责人**：{safe_md(incident.get('owner') or '未指定', 40)}"
        )

    @staticmethod
    def _root_text(title: str, conclusion: str, confidence: Any, detail: str, extra_line: str = "") -> str:
        lines = [
            f"**{title}**",
            f"**结论**：{safe_md(conclusion or '-', 110)}",
        ]
        if confidence is not None:
            try:
                conf_pct = f"{int(round(float(confidence) * 100))}%"
            except Exception:
                conf_pct = str(confidence)
            lines.append(f"**AI 置信度**：{conf_pct}")
        if extra_line:
            lines.append(extra_line)
        if detail:
            lines.append(f"**定位说明**：{safe_md(detail, 230)}")
        return "\n".join(lines)

    @staticmethod
    def _evidence_text(report: DiagnosisReport) -> str:
        items = [safe_md(e, 150) for e in (report.evidence or [])[:3] if str(e or "").strip()]
        if not items:
            return ""
        lines = [f"**📌 关键证据 Top{len(items)}**"]
        lines.extend(f"{i}. {e}" for i, e in enumerate(items, 1))
        return "\n".join(lines)

    @staticmethod
    def _sop_text(report: DiagnosisReport, incident: dict[str, Any], heading: str = "🛠 人工处置建议") -> str:
        target = safe_md(report.recommended_target or incident.get("container") or incident.get("service") or "", 60)
        lines = [f"**{heading}**"]
        steps: list[str] = []
        for s in (report.manual_steps or [])[:2]:
            clean = safe_md(s, 110)
            if clean:
                steps.append(clean)
        if steps:
            lines.extend(f"{i}. {s}" for i, s in enumerate(steps, 1))
        else:
            lines.append("1. 结合上方根因与证据检查容器状态及依赖连通性")

        cmd = native_command_for("restart_container", target) if target else ""
        for raw in (report.manual_steps or []):
            if "`" in raw:
                seg = raw.split("`")[1].strip()
                if seg.startswith(("docker ", "df ", "free ", "top ", "curl ")) and len(seg) < 160:
                    cmd = seg
                    break
        cmd = safe_md(cmd, 160)
        if cmd:
            lines.append(f"参考命令：{cmd}")
        return "\n".join(lines)

    def send_auto_heal_report(
        self, incident: dict[str, Any], report: DiagnosisReport, remediation: dict[str, Any]
    ) -> bool:
        now = time.time()
        mttr_val = incident.get("mttr_seconds")
        if mttr_val is None:
            mttr_val = max(0.0, now - float(incident.get("created_at") or now))
        dur = mttr_display(mttr_val)
        action_cn = ACTION_CN.get(remediation.get("action", ""), remediation.get("action", "自动修复"))
        target = safe_md(remediation.get("target") or incident.get("container") or incident.get("service"), 50)
        exec_out = safe_md(remediation.get("execution_output") or "执行完成", 140)
        post_detail = safe_md(remediation.get("post_check_detail") or "业务探活复检通过", 150)

        block_root = self._root_text(
            "🎯 根因定位",
            report.summary or report.root_cause,
            report.confidence,
            report.root_cause,
        )
        block_act = (
            f"**🛠 AI 处置结果**\n"
            f"执行动作：{action_cn}（{target}）\n"
            f"处置结果：{exec_out}\n"
            f"复检结论：通过（{post_detail}）"
        )
        block_ev = self._evidence_text(report)
        block_sop = (
            "**🛠 人工处置建议**\n"
            "已自动恢复闭环，无需人工介入；若后续再次复发，可先执行以下命令首查：\n"
            f"参考命令：{safe_md(native_command_for('restart_container', target), 150)}"
        )
        # 紧凑成 3 个 div 块（减少分隔线高度）
        b1 = self._meta_block("发生时间", incident.get("created_at"), "全程 MTTR", dur, incident)
        b2 = f"{block_root}\n\n{block_act}"
        b3 = f"{block_ev}\n\n{block_sop}" if block_ev else block_sop

        title = f"🟢【已自愈】AI 自动自愈闭环 · {safe_md(incident.get('service'), 40)}"
        card = build_feishu_webhook_card(title, color="green", blocks=[b1, b2, b3])
        plain_md = f"服务 {safe_md(incident.get('service'))} 已由 AI 自愈（MTTR {dur}）。根因：{safe_md(report.summary or report.root_cause, 160)}"
        return self._dispatch(card, plain_title=title, plain_md=plain_md, mention_policy="none", level_label="AUTO-HEAL")

    def send_high_alert(
        self,
        incident: dict[str, Any],
        report: DiagnosisReport,
        *,
        escalation_reason: str = "",
        failure_detail: str = "",
        kind: str = "high_risk",
    ) -> bool:
        level = classify_alert_level(incident, report, kind=kind)
        if level == "P3":
            return self.send_attention_notice(incident, report, reason=escalation_reason)

        now = time.time()
        created = float(incident.get("created_at") or now)
        dur_text = human_duration(now - created)
        target = safe_md(report.recommended_target or incident.get("container") or incident.get("service"), 50)

        if level == "P1":
            if kind == "self_heal_failed":
                title_prefix = "AI 自愈失败升级"
            elif kind == "circuit_breaker":
                title_prefix = "自愈冷却/熔断保护"
            else:
                title_prefix = "紧急故障告警"
            title = f"🔴【P1 紧急】{title_prefix} · {safe_md(incident.get('service'), 40)}"
            color, mention_policy = "red", "p1"
        else:
            title = f"🟠【P2 重要】异常需人工处置 · {safe_md(incident.get('service'), 40)}"
            color, mention_policy = "orange", "p2"

        if kind == "circuit_breaker":
            act_detail = f"已拦截自动变更（{safe_md(escalation_reason or '触发冷却/熔断保护', 130)}）"
        elif kind == "self_heal_failed" or failure_detail:
            act_detail = f"已尝试自动修复（{target}）但复检未通过：{safe_md(failure_detail, 160)}；已停止自动重试"
        else:
            reason_short = escalation_reason if escalation_reason and escalation_reason not in (report.root_cause or "") else "按安全策略交由人工处置"
            act_detail = f"零自动变更（{safe_md(reason_short, 100)}），转人工处置"

        b1 = self._meta_block("发生时间", created, "持续时长", dur_text, incident)
        b2 = (
            f"{self._root_text('🎯 根因定位', report.summary or report.root_cause, report.confidence, report.root_cause or report.summary)}\n\n"
            f"**🛠 AI 处置结果**\n{act_detail}"
        )
        block_ev = self._evidence_text(report)
        block_sop = self._sop_text(report, incident)
        b3 = f"{block_ev}\n\n{block_sop}" if block_ev else block_sop

        blocks: list[str] = []
        mention_md = self._mentions_text(mention_policy)
        if mention_md:
            blocks.append(mention_md)
        blocks.extend([b1, b2, b3])

        card = build_feishu_webhook_card(title, color=color, blocks=blocks)
        plain_md = (
            f"{title}\n业务服务：{safe_md(incident.get('service'))}，负责人：{safe_md(incident.get('owner') or '未指定')}\n"
            f"结论：{safe_md(report.summary or report.root_cause, 100)}\n"
            f"定位说明：{safe_md(report.root_cause, 180)}\n"
            f"人工建议：{safe_md('；'.join((report.manual_steps or [])[:2]), 150)}"
        )
        return self._dispatch(card, plain_title=title, plain_md=plain_md, mention_policy=mention_policy, level_label=level)

    def send_attention_notice(
        self, incident: dict[str, Any], report: DiagnosisReport, *, reason: str = ""
    ) -> bool:
        now = time.time()
        created = float(incident.get("created_at") or now)
        b1 = self._meta_block("发生时间", created, "持续时长", human_duration(now - created), incident)
        b2 = (
            f"{self._root_text('🔎 现象定位', report.summary or reason, report.confidence, report.root_cause or reason)}\n\n"
            f"**🛠 AI 处置结果**\n未执行自动变更（当前服务仍可用，列入关注观察；若升级为 5xx 或宕机将自动升级告警）"
        )
        block_ev = self._evidence_text(report)
        block_sop = self._sop_text(report, incident, heading="🛠 人工处置建议（观察参考）")
        b3 = f"{block_ev}\n\n{block_sop}" if block_ev else block_sop

        title = f"🟡【P3 关注】运行异常苗头提醒 · {safe_md(incident.get('service'), 40)}"
        card = build_feishu_webhook_card(title, color="yellow", blocks=[b1, b2, b3])
        plain_md = f"[P3 关注] {safe_md(incident.get('service'))} 服务仍可用但有异常苗头：{safe_md(report.summary or reason, 150)}"
        return self._dispatch(card, plain_title=title, plain_md=plain_md, mention_policy="none", level_label="P3")

    def send_recovery_notice(
        self, incident: dict[str, Any], *, reason: str, recovery_source: str
    ) -> bool:
        now = time.time()
        resolved_ts = float(incident.get("resolved_at") or now)
        created = float(incident.get("created_at") or resolved_ts)
        mttr = incident.get("mttr_seconds")
        if mttr is None:
            mttr = max(0.0, resolved_ts - created)
        prev_level = str(incident.get("alert_level") or "")
        prev_level_text = LEVEL_LABELS.get(prev_level, prev_level or "-")

        b1 = self._meta_block("发生时间", created, "恢复耗时(MTTR)", mttr_display(mttr), incident)
        b2 = (
            f"**✅ 恢复结论**\n"
            f"**结论**：服务已恢复健康并完成闭环结单\n"
            f"**原告警级别**：{prev_level_text}（原首次触发时间：{fmt_time(created)}）\n"
            f"**定位说明**：{safe_md(reason, 200)}\n\n"
            f"**🛠 AI 处置结果（恢复感知）**\n"
            f"恢复方式：{safe_md(recovery_source, 60)}\n"
            f"恢复结果：已自动感知并核销事件，全程恢复耗时 {mttr_display(mttr)}"
        )
        extra_ev = safe_md("；".join((incident.get("diagnosis") or {}).get("evidence", [])[:2]), 120) if incident.get("diagnosis") else ""
        b3 = (
            f"**🛠 人工处置建议**\n"
            f"故障已闭环恢复，无需人工处置；建议观察 15 分钟监控曲线确认稳定。\n"
            + (f"恢复参考证据：{extra_ev}" if extra_ev else "")
        )
        title = f"✅【已恢复】故障恢复闭环 · {safe_md(incident.get('service'), 40)}"
        card = build_feishu_webhook_card(title, color="green", blocks=[b1, b2, b3])
        plain_md = (
            f"{safe_md(incident.get('service'))} 故障已恢复（原告警 {prev_level_text}，MTTR {mttr_display(mttr)}）。\n"
            f"恢复方式：{safe_md(recovery_source)}，说明：{safe_md(reason, 140)}"
        )
        return self._dispatch(card, plain_title=title, plain_md=plain_md, mention_policy="none", level_label="RECOVERED")


def level_label_of(level: str) -> str:
    return LEVEL_LABELS.get(level, level)
