import base64
import datetime
import hashlib
import hmac
import json
import logging
import re
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any

import httpx

from app.config import Settings
from app.db.database import Database
from app.models import DiagnosisReport
from app.remediation.executor import ACTION_METADATA, RemediationEngine

if TYPE_CHECKING:
    from app.agent.orchestrator import DiagnosticAgent

logger = logging.getLogger("opspilot.notify")

FEISHU_API_BASE = "https://open.feishu.cn/open-apis"

REPAIR_INTENT_KEYWORDS = (
    "修",
    "重启",
    "清理",
    "执行",
    "批准",
    "同意",
    "处理",
    "恢复",
    "拉起",
    "驳回",
    "拒绝",
    "提案",
    "rem-",
)


def _clip(text: str | None, limit: int = 90) -> str:
    """将长句裁剪为简洁易读的一行摘要，避免群卡片文字堆叠。"""
    clean = " ".join((text or "").split())
    if len(clean) <= limit:
        return clean
    return clean[: max(10, limit - 1)].rstrip() + "…"


def build_proposal_action_buttons(proposal: dict[str, Any] | None) -> list[dict[str, Any]]:
    """为待处置白名单修复提案生成飞书交互式确认/驳回按钮（内置防误触二次确认弹窗）。"""
    if not proposal:
        return []
    if proposal.get("status") != "pending_approval":
        return []
    act = proposal.get("action") or ""
    if act == "manual_escalation":
        return []

    rem_id = proposal["id"]
    inc_id = proposal["incident_id"]
    target = proposal.get("target") or ""
    act_label = ACTION_METADATA.get(act, {}).get("label", act)

    return [
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "✅ 确认执行修复"},
            "type": "primary",
            "value": {
                "op": "approve",
                "rem_id": rem_id,
                "inc_id": inc_id,
                "action": act,
                "target": target,
            },
            "confirm": {
                "title": {"tag": "plain_text", "content": "确认执行安全修复？"},
                "text": {
                    "tag": "plain_text",
                    "content": f"将按白名单执行「{act_label}」（{act} → {target}），执行后自动健康复检并闭环。",
                },
            },
        },
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "❌ 驳回提案"},
            "type": "danger",
            "value": {
                "op": "reject",
                "rem_id": rem_id,
                "inc_id": inc_id,
            },
            "confirm": {
                "title": {"tag": "plain_text", "content": "确认驳回修复提案？"},
                "text": {
                    "tag": "plain_text",
                    "content": f"将否决提案 {rem_id} 并记录审计日志，不执行任何生产变更。",
                },
            },
        },
    ]


def build_toggle_auto_buttons(enabled: bool) -> list[dict[str, Any]]:
    """为自然语言触发的自动自愈开关变更生成确认/取消交互按钮。"""
    label = "✅ 确认开启自动自愈" if enabled else "⏸️ 确认关闭自动自愈"
    desc = (
        "开启后，白名单内的低风险清理与托管容器恢复将由 AI 自动执行并复检。"
        if enabled
        else "关闭后，后续故障将仅推送诊断方案与审批按钮，等待人工点击确认后再执行。"
    )
    return [
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": label},
            "type": "primary" if enabled else "danger",
            "value": {"op": "toggle_auto", "enabled": enabled},
            "confirm": {
                "title": {"tag": "plain_text", "content": f"确认{'开启' if enabled else '关闭'} AI 自动自愈？"},
                "text": {"tag": "plain_text", "content": desc},
            },
        },
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "取消"},
            "type": "default",
            "value": {"op": "cancel", "label": "切换自动自愈"},
        },
    ]


def build_prune_buttons(days: int) -> list[dict[str, Any]]:
    """为自然语言触发的历史数据清理生成确认/取消交互按钮。"""
    return [
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": f"🧹 确认清理历史（保留 {days} 天）"},
            "type": "danger",
            "value": {"op": "prune", "days": days},
            "confirm": {
                "title": {"tag": "plain_text", "content": "确认清理已闭环历史数据？"},
                "text": {
                    "tag": "plain_text",
                    "content": f"将安全清理 {days} 天前的已闭环事件/告警/旧日志并回收空间，正在处理的活跃故障不受影响。",
                },
            },
        },
        {
            "tag": "button",
            "text": {"tag": "plain_text", "content": "取消"},
            "type": "default",
            "value": {"op": "cancel", "label": "清理历史数据"},
        },
    ]


def build_feishu_card(
    title: str,
    markdown_body: str,
    color: str = "blue",
    *,
    fields: list[tuple[str, str]] | None = None,
    action_buttons: list[dict[str, Any]] | None = None,
    footer_note: str | None = None,
) -> dict[str, Any]:
    """
    构造整齐简洁的飞书交互式彩色卡片：
    - 顶部彩色标题栏
    - 可选双列对齐字段网格（fields）
    - 精简 Markdown 主体
    - 可选底部一键审批交互按钮（action_buttons）
    - 可选灰字辅助注脚（footer_note）
    """
    elements: list[dict[str, Any]] = []

    if fields:
        elements.append(
            {
                "tag": "div",
                "fields": [
                    {
                        "is_short": True,
                        "text": {
                            "tag": "lark_md",
                            "content": f"**{k}**\n{v}",
                        },
                    }
                    for k, v in fields
                ],
            }
        )
        if markdown_body.strip():
            elements.append({"tag": "hr"})

    if markdown_body.strip():
        elements.append({"tag": "markdown", "content": markdown_body.strip()})

    if action_buttons:
        elements.append({"tag": "hr"})
        elements.append({"tag": "action", "actions": action_buttons})

    if footer_note:
        elements.append(
            {
                "tag": "note",
                "elements": [{"tag": "plain_text", "content": footer_note}],
            }
        )

    return {
        "config": {"wide_screen_mode": True, "update_multi": True},
        "header": {
            "title": {"tag": "plain_text", "content": title},
            "template": color,
        },
        "elements": elements,
    }


class FeishuAppClient:
    """飞书企业自建应用轻量化 Open API 客户端（统一负责发告警卡片、原消息回复、卡片更新与自动发现群聊）。"""

    def __init__(self, app_id: str, app_secret: str):
        self.app_id = app_id
        self.app_secret = app_secret
        self._token_lock = threading.Lock()
        self._token: str = ""
        self._token_expire_at: float = 0.0

    def get_tenant_access_token(self) -> str:
        now = time.time()
        with self._token_lock:
            if self._token and now < self._token_expire_at - 300:
                return self._token
            with httpx.Client(timeout=8.0) as client:
                resp = client.post(
                    f"{FEISHU_API_BASE}/auth/v3/tenant_access_token/internal",
                    json={"app_id": self.app_id, "app_secret": self.app_secret},
                )
                resp.raise_for_status()
                data = resp.json()
            if data.get("code") not in (0, None):
                raise RuntimeError(f"获取飞书 tenant_access_token 失败: {data}")
            self._token = str(data["tenant_access_token"])
            expire = int(data.get("expire") or 7200)
            self._token_expire_at = now + expire
            return self._token

    def discover_first_chat_id(self) -> str | None:
        """查询机器人所在群列表，自动发现第一个群聊 chat_id（需应用具备群列表读取权限时生效）。"""
        try:
            token = self.get_tenant_access_token()
            with httpx.Client(timeout=8.0) as client:
                resp = client.get(
                    f"{FEISHU_API_BASE}/im/v1/chats",
                    params={"page_size": 20},
                    headers={"Authorization": f"Bearer {token}"},
                )
                resp.raise_for_status()
                data = resp.json()
            if data.get("code") == 0:
                items = (data.get("data") or {}).get("items") or []
                if items and items[0].get("chat_id"):
                    return str(items[0]["chat_id"])
        except Exception as exc:
            logger.debug("自动查询飞书群列表未命中（可直接在群内 @机器人 发任意消息自动绑定）: %s", exc)
        return None

    def send_card_to_chat(
        self,
        chat_id: str,
        title: str,
        markdown_body: str,
        color: str = "blue",
        *,
        fields: list[tuple[str, str]] | None = None,
        action_buttons: list[dict[str, Any]] | None = None,
        footer_note: str | None = None,
    ) -> bool:
        card_json = json.dumps(
            build_feishu_card(
                title,
                markdown_body,
                color,
                fields=fields,
                action_buttons=action_buttons,
                footer_note=footer_note,
            ),
            ensure_ascii=False,
        )
        try:
            token = self.get_tenant_access_token()
            with httpx.Client(timeout=8.0) as client:
                resp = client.post(
                    f"{FEISHU_API_BASE}/im/v1/messages",
                    params={"receive_id_type": "chat_id"},
                    headers={"Authorization": f"Bearer {token}"},
                    json={
                        "receive_id": chat_id,
                        "msg_type": "interactive",
                        "content": card_json,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
            if data.get("code") not in (0, None):
                logger.warning("飞书应用发卡到群 %s 被拒: %s", chat_id, data)
                return False
            logger.info("已通过飞书应用机器人推送卡片到会话 %s：%s", chat_id, title)
            return True
        except Exception as exc:
            logger.warning("飞书应用发卡到群 %s 异常: %s", chat_id, exc)
            return False

    def reply_card_to_message(
        self,
        message_id: str,
        title: str,
        markdown_body: str,
        color: str = "blue",
        *,
        fields: list[tuple[str, str]] | None = None,
        action_buttons: list[dict[str, Any]] | None = None,
        footer_note: str | None = None,
    ) -> bool:
        card_json = json.dumps(
            build_feishu_card(
                title,
                markdown_body,
                color,
                fields=fields,
                action_buttons=action_buttons,
                footer_note=footer_note,
            ),
            ensure_ascii=False,
        )
        try:
            token = self.get_tenant_access_token()
            with httpx.Client(timeout=8.0) as client:
                resp = client.post(
                    f"{FEISHU_API_BASE}/im/v1/messages/{message_id}/reply",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"msg_type": "interactive", "content": card_json},
                )
                resp.raise_for_status()
                data = resp.json()
            if data.get("code") not in (0, None):
                logger.warning("飞书应用回复消息 %s 被拒: %s", message_id, data)
                return False
            logger.info("已通过飞书应用机器人回复消息 %s：%s", message_id, title)
            return True
        except Exception as exc:
            logger.warning("飞书应用回复消息 %s 异常: %s", message_id, exc)
            return False

    def update_card_message(self, message_id: str, card_dict: dict[str, Any]) -> bool:
        """原地刷新已发送的飞书交互卡片（用于点击审批后回写最终复检结果）。"""
        card_json = json.dumps(card_dict, ensure_ascii=False)
        try:
            token = self.get_tenant_access_token()
            with httpx.Client(timeout=8.0) as client:
                resp = client.patch(
                    f"{FEISHU_API_BASE}/im/v1/messages/{message_id}",
                    headers={"Authorization": f"Bearer {token}"},
                    json={"content": card_json},
                )
                resp.raise_for_status()
                data = resp.json()
            if data.get("code") not in (0, None):
                logger.warning("飞书原地更新卡片 %s 被拒: %s", message_id, data)
                return False
            return True
        except Exception as exc:
            logger.warning("飞书原地更新卡片 %s 异常: %s", message_id, exc)
            return False


def native_command_for(action: str, target: str, host_project_dir: str = "/opt/opspilot") -> str:
    """将白名单动作映射为直观透明的原生 Linux / Docker 命令（供人工参考或直接执行）。"""
    base = host_project_dir.rstrip("/")
    if action == "clean_temp_logs":
        return f"rm -f {base}/data/chaos_disk/*.log {base}/data/chaos_disk/*.tmp"
    if action == "restart_container":
        return f"docker restart {target or 'opspilot-demo-service'}"
    if action == "reset_demo_chaos":
        return "curl -X POST http://127.0.0.1:8001/internal/chaos/reset"
    return "top -bn1 | head -n 15 && free -h && df -h / && docker ps -a"


def verify_shared_token(provided: str | None, expected: str) -> bool:
    """恒定时间 Token 校验；未配置 expected 时放行（便于本地调试），生产务必在 .env 配置。"""
    if not expected:
        return True
    if not provided:
        return False
    return hmac.compare_digest(provided.strip(), expected.strip())


def verify_dingtalk_signature(timestamp: str | None, sign: str | None, secret: str) -> bool:
    """钉钉 Outgoing 机器人标准 HMAC-SHA256 签名校验（含 1 小时重放保护）。"""
    if not secret:
        return True
    if not timestamp or not sign:
        return False
    try:
        ts_ms = int(timestamp)
        if abs(int(time.time() * 1000) - ts_ms) > 3600 * 1000:
            return False
    except ValueError:
        return False
    string_to_sign = f"{timestamp}\n{secret}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), string_to_sign, digestmod=hashlib.sha256).digest()
    expected = base64.b64encode(digest).decode("utf-8")
    return hmac.compare_digest(expected, sign.strip())


class ChatOpsNotifier:
    """
    全平台出站通知器：支持飞书应用机器人（推荐 · 长连接统一发卡与交互按钮）、飞书/钉钉/企微 Webhook。
    """

    def __init__(self, cfg: Settings, db: Database | None = None):
        self.cfg = cfg
        self.db = db
        self.feishu_app: FeishuAppClient | None = (
            FeishuAppClient(cfg.feishu_app_id, cfg.feishu_app_secret)
            if cfg.feishu_app_enabled
            else None
        )

    def resolve_feishu_chat_id(self) -> str | None:
        """按优先级解析飞书主动推卡目标会话：.env 显式指定 > SQLite 已绑定群 > API 自动发现。"""
        if self.cfg.feishu_chat_id:
            return self.cfg.feishu_chat_id
        if self.db is not None:
            saved = self.db.get_state("feishu_default_chat_id")
            if saved:
                return saved
        if self.feishu_app is not None:
            discovered = self.feishu_app.discover_first_chat_id()
            if discovered:
                if self.db is not None:
                    self.db.set_state("feishu_default_chat_id", discovered)
                    self.db.set_state("feishu_default_chat_type", "group")
                return discovered
        return None

    def reply_feishu_card(
        self,
        title: str,
        markdown_body: str,
        ok: bool = True,
        message_id: str | None = None,
        chat_id: str | None = None,
        *,
        color: str | None = None,
        fields: list[tuple[str, str]] | None = None,
        action_buttons: list[dict[str, Any]] | None = None,
        footer_note: str | None = None,
    ) -> bool:
        """飞书长连接收到用户消息后，优先直接回复原消息卡片，失败时回退至同会话发卡或 Webhook。"""
        card_color = color or ("green" if ok else "orange")
        if self.feishu_app is not None:
            if message_id and self.feishu_app.reply_card_to_message(
                message_id,
                title,
                markdown_body,
                card_color,
                fields=fields,
                action_buttons=action_buttons,
                footer_note=footer_note,
            ):
                return True
            if chat_id and self.feishu_app.send_card_to_chat(
                chat_id,
                title,
                markdown_body,
                card_color,
                fields=fields,
                action_buttons=action_buttons,
                footer_note=footer_note,
            ):
                return True
        return self._post_card(
            title,
            markdown_body,
            color=card_color,
            fields=fields,
            action_buttons=action_buttons,
            footer_note=footer_note,
        )

    def _post_card(
        self,
        title: str,
        markdown_body: str,
        color: str = "blue",
        *,
        fields: list[tuple[str, str]] | None = None,
        action_buttons: list[dict[str, Any]] | None = None,
        footer_note: str | None = None,
    ) -> bool:
        # 优先使用统一的飞书企业自建应用机器人发卡（支持交互按钮、双列网格与单机器人收发）
        if self.feishu_app is not None:
            chat_id = self.resolve_feishu_chat_id()
            if chat_id:
                if self.feishu_app.send_card_to_chat(
                    chat_id,
                    title,
                    markdown_body,
                    color,
                    fields=fields,
                    action_buttons=action_buttons,
                    footer_note=footer_note,
                ):
                    return True
            else:
                logger.warning(
                    "飞书应用机器人已启用但尚未绑定默认群，请在飞书群内 @机器人 发送任意消息或「绑定本群」以自动绑定。"
                )

        provider = self.cfg.chatops_provider
        url = self.cfg.chatops_webhook_url
        if provider == "none" or not url:
            return False

        payload: dict[str, Any]
        if provider == "feishu":
            payload = {
                "msg_type": "interactive",
                "card": build_feishu_card(
                    title,
                    markdown_body,
                    color,
                    fields=fields,
                    action_buttons=action_buttons,
                    footer_note=footer_note,
                ),
            }
        elif provider == "dingtalk":
            payload = {
                "msgtype": "markdown",
                "markdown": {
                    "title": title,
                    "text": f"### {title}\n\n{markdown_body}",
                },
            }
        elif provider == "wecom":
            payload = {
                "msgtype": "markdown",
                "markdown": {"content": f"### {title}\n{markdown_body}"},
            }
        else:
            return False

        try:
            with httpx.Client(timeout=6.0) as client:
                resp = client.post(url, json=payload)
                resp.raise_for_status()
                try:
                    data = resp.json()
                except Exception:
                    data = {}
                if isinstance(data, dict):
                    err_code = data.get("code", data.get("errcode", data.get("StatusCode", 0)))
                    if err_code not in (0, None, "0"):
                        logger.warning(
                            "ChatOps (%s) 接口返回业务拒绝 (code=%s): %s",
                            provider,
                            err_code,
                            data,
                        )
                        return False
            logger.info("已通过 %s 推送通知：%s", provider, title)
            return True
        except Exception as exc:
            logger.warning("ChatOps (%s) 推送失败，不影响主流程: %s", provider, exc)
            return False

    def send_incident_report(
        self, incident: dict[str, Any], report: DiagnosisReport, proposal: dict[str, Any] | None
    ) -> bool:
        auto_done = bool(
            proposal
            and proposal.get("status") == "succeeded"
            and proposal.get("approved_by") == "auto-l1-policy"
        )
        sev = incident["severity"].upper()
        sops = ", ".join(report.matched_sops[:2]) if report.matched_sops else "无"

        if auto_done and proposal:
            title = f"✅ AI 已自动自愈 · {incident['service']}"
            mttr = incident.get("mttr_seconds") or "-"
            fields = [
                ("事件编号", f"`{incident['id']}`"),
                ("闭环 MTTR", f"**`{mttr}s`**"),
                ("自愈动作", f"`{proposal['action']}`"),
                ("收敛告警", f"{incident['raw_alert_count']} 条 · {sev}"),
            ]
            body = (
                f"**根因**：{_clip(report.root_cause, 95)}\n"
                f"**执行**：{_clip(proposal.get('execution_output'), 85)}\n"
                f"**复检**：`{proposal.get('post_check_status')}` — {_clip(proposal.get('post_check_detail'), 70)}\n"
                f"**闭环 MTTR**：`{mttr}s`"
            )
            footer = f"命中 SOP：{sops} ｜ 查看完整证据请发：详情 {incident['id']}"
            return self._post_card(title, body, color="green", fields=fields, footer_note=footer)

        color = "red" if sev == "CRITICAL" else "orange"
        title = f"🚨 待处置 [{sev}] · {incident['service']}"
        ev_items = [f"- {_clip(e, 72)}" for e in (report.evidence or [])[:2]]
        ev_block = "\n".join(ev_items) if ev_items else "- 详见完整诊断报告"

        fields = [
            ("事件编号", f"`{incident['id']}`"),
            ("收敛告警", f"{incident['raw_alert_count']} 条（{', '.join(incident['alert_names'][:2])}）"),
        ]
        buttons: list[dict[str, Any]] = []
        extra_line = ""
        footer = f"SOP：{sops} ｜ 诊断耗时 {round(report.diagnosis_duration_ms / 1000.0, 1)}s"

        if proposal:
            act = proposal["action"]
            act_label = ACTION_METADATA.get(act, {}).get("label", act)
            native_cmd = native_command_for(act, proposal["target"], self.cfg.host_project_dir)
            fields.append(("建议动作", f"[{proposal['risk_level']}] {act_label}"))
            fields.append(("目标对象", f"`{proposal['target']}`"))

            if proposal.get("status") == "blocked_guardrail":
                extra_line = (
                    f"**护栏拦截**：{_clip(proposal.get('execution_output'), 85)}\n"
                    f"**原生命令**：`{native_cmd}`"
                )
                footer = f"人工处理后可回复：结单 {incident['id']} ｜ {footer}"
            elif act == "manual_escalation":
                extra_line = f"**高危红线**：需人工介入排查\n**参考命令**：`{native_cmd}`"
                footer = f"处理后回复：结单 {incident['id']} ｜ {footer}"
            else:
                extra_line = f"**参考命令**：`{native_cmd}`"
                buttons = build_proposal_action_buttons(proposal)
                footer = f"提案 {proposal['id']} ｜ 点下方按钮一键执行，或回复 详情 {incident['id']}"

        body = (
            f"**根因**：{_clip(report.root_cause, 95)}\n"
            f"**关键证据**：\n{ev_block}\n"
            + (f"{extra_line}" if extra_line else "")
        )
        return self._post_card(
            title,
            body,
            color=color,
            fields=fields,
            action_buttons=buttons or None,
            footer_note=footer,
        )

    def send_resolution_notice(
        self,
        incident: dict[str, Any],
        reason: str,
        post_check_detail: str = "",
    ) -> bool:
        title = f"✅ 已恢复闭环 · {incident['service']}"
        mttr = incident.get("mttr_seconds")
        mttr_str = f"{mttr}s" if mttr is not None else "-"
        fields = [
            ("事件编号", f"`{incident['id']}`"),
            ("实测 MTTR", f"**`{mttr_str}`**"),
        ]
        body = f"**恢复说明**：{_clip(reason, 90)}"
        if post_check_detail:
            body += f"\n**健康复检**：{_clip(post_check_detail, 85)}"
        return self._post_card(title, body, color="green", fields=fields)

    def send_command_reply(
        self,
        title: str,
        markdown_body: str,
        ok: bool = True,
        *,
        fields: list[tuple[str, str]] | None = None,
        action_buttons: list[dict[str, Any]] | None = None,
        footer_note: str | None = None,
    ) -> bool:
        return self._post_card(
            title,
            markdown_body,
            color="green" if ok else "orange",
            fields=fields,
            action_buttons=action_buttons,
            footer_note=footer_note,
        )


class ChatOpsCommandRouter:
    """
    企业级双轨安全路由引擎：
    - 轨道 1（确定性快路径）：变更与快捷查询指令 0ms 精确匹配，杜绝误操作
    - 轨道 2（自然语言 AI 助手）：未命中固定指令时路由给大模型 + 5 个只读 L0 工具实时查真数据；
      若识别出变更意图且存在待审批提案，自动附带交互式「确认执行 / 驳回」按钮卡片。
    """

    def __init__(
        self,
        cfg: Settings,
        db: Database,
        remediator: RemediationEngine,
        notifier: ChatOpsNotifier,
        agent: "DiagnosticAgent | None" = None,
    ):
        self.cfg = cfg
        self.db = db
        self.remediator = remediator
        self.notifier = notifier
        self.agent = agent
        self._seen_lock = threading.Lock()
        self._seen_events: deque[str] = deque(maxlen=500)
        self._seen_set: set[str] = set()

    def is_duplicate_event(self, event_id: str | None) -> bool:
        """防止飞书/钉钉回调超时重试导致同一条指令重复执行。"""
        if not event_id:
            return False
        with self._seen_lock:
            if event_id in self._seen_set:
                return True
            if len(self._seen_events) == self._seen_events.maxlen:
                evicted = self._seen_events.popleft()
                self._seen_set.discard(evicted)
            self._seen_events.append(event_id)
            self._seen_set.add(event_id)
            return False

    @staticmethod
    def _clean_text(raw: str) -> str:
        txt = re.sub(r"@_user_\d+", "", raw or "")
        txt = re.sub(r"@[\w\-\u4e00-\u9fff]+", "", txt)
        return " ".join(txt.strip().split())

    def handle_message(
        self,
        raw_text: str,
        operator: str = "chatops-sre",
        push_reply: bool = False,
        chat_id: str | None = None,
        chat_type: str | None = None,
    ) -> dict[str, Any]:
        text = self._clean_text(raw_text)
        if not text:
            return self._finish(
                "OpsPilot 运维助手",
                self._help_text(),
                ok=True,
                push_reply=push_reply,
                color="blue",
                footer_note="💡 日常巡检可直接用自然语言提问；变更操作会弹出按钮确认",
            )

        parts = text.split()
        cmd = parts[0].lower()
        rest = parts[1:]

        # --- 轨道 1：确定性快路径 ---
        if cmd in ("在吗", "你好", "hi", "hello", "ping", "在么"):
            bound = self.notifier.resolve_feishu_chat_id() if self.cfg.feishu_app_enabled else None
            fields = [
                ("AI 引擎", f"`{self.cfg.llm_model}` ({self.cfg.effective_llm_mode})"),
                ("自动自愈", "✅ 已开启" if self.cfg.auto_remediate_l1 else "⏸️ 已关闭"),
            ]
            if bound:
                fields.append(("推送群状态", "✅ 已自动绑定"))
            return self._finish(
                "🤖 OpsPilot 运维助手在线",
                self._help_text(),
                ok=True,
                push_reply=push_reply,
                color="green",
                fields=fields,
                footer_note="💡 直接提问即可实时查监控；涉及变更会自动弹出确认按钮",
            )

        if cmd in ("绑定本群", "绑定群", "绑定", "bind"):
            if not chat_id:
                return self._finish(
                    "无法识别会话 ID",
                    "请在飞书群里直接 `@机器人 绑定本群`，或在 `.env` 设置 `FEISHU_CHAT_ID`。",
                    ok=False,
                    push_reply=push_reply,
                )
            self.db.set_state("feishu_default_chat_id", chat_id)
            self.db.set_state("feishu_default_chat_type", chat_type or "group")
            self.db.add_audit_log(
                actor=operator,
                event_type="chatops_chat_bound",
                detail=f"绑定飞书默认告警推送会话：{chat_id}（type={chat_type or 'group'}）",
            )
            return self._finish(
                "✅ 已绑定当前群聊",
                "后续所有告警诊断、AI 自愈与恢复通知将统一推送到本群。",
                ok=True,
                push_reply=push_reply,
                fields=[("会话 ID", f"`{chat_id}`"), ("持久化", "重启不丢失")],
                extra={"chat_id": chat_id},
            )

        if cmd in ("帮助", "help", "?", "指令"):
            return self._finish(
                "OpsPilot 使用速查",
                self._help_text(),
                ok=True,
                push_reply=push_reply,
                color="blue",
                footer_note="💡 也可以直接用自然语言提问，如：服务器现在负载高不高？",
            )

        if cmd in ("状态", "总览", "stats", "status"):
            return self._cmd_stats(push_reply)

        if cmd in ("活跃", "告警", "列表", "list", "ls"):
            return self._cmd_active(push_reply)

        if cmd in ("详情", "查看", "show", "detail"):
            return self._cmd_show(rest[0] if rest else None, push_reply)

        if cmd in ("执行", "批准", "修复", "同意", "approve", "exec", "fix"):
            return self._cmd_approve(
                rem_id=rest[0] if rest else None,
                comment=" ".join(rest[1:]) if len(rest) > 1 else "经 ChatOps 批准由 AI 执行",
                operator=operator,
                push_reply=push_reply,
            )

        if cmd in ("驳回", "拒绝", "reject"):
            return self._cmd_reject(
                rem_id=rest[0] if rest else None,
                comment=" ".join(rest[1:]) if len(rest) > 1 else "经 ChatOps 评估驳回提案",
                operator=operator,
                push_reply=push_reply,
            )

        if cmd in ("结单", "关闭", "resolve", "close"):
            return self._cmd_resolve(
                inc_id=rest[0] if rest else None,
                comment=" ".join(rest[1:]) if len(rest) > 1 else "经 ChatOps 手动结单",
                operator=operator,
                push_reply=push_reply,
            )

        if cmd in ("审计", "日志", "audit"):
            return self._cmd_audit(rest[0] if rest else None, push_reply)

        if cmd in ("开启自愈", "打开自愈"):
            return self._cmd_toggle_auto(True, operator, push_reply)

        if cmd in ("关闭自愈", "停止自愈"):
            return self._cmd_toggle_auto(False, operator, push_reply)

        if cmd == "auto" and rest and rest[0].lower() in ("on", "off"):
            return self._cmd_toggle_auto(rest[0].lower() == "on", operator, push_reply)

        if cmd in ("清理历史", "清理", "prune", "clean"):
            return self._cmd_prune(rest[0] if rest else None, operator, push_reply)

        # --- 轨道 1.5：自然语言运维变更意图识别（秒级弹出交互确认按钮卡片，绝不越权执行） ---
        nl_confirm = self._detect_natural_mutation_intent(text, push_reply)
        if nl_confirm is not None:
            return nl_confirm

        # --- 轨道 2：自然语言只读 AI 运维助手 ---
        if self.agent is not None:
            return self._cmd_ai_chat(text, push_reply)

        return self._finish(
            "OpsPilot 使用速查",
            f"未识别指令：`{text}`\n\n{self._help_text()}",
            ok=False,
            push_reply=push_reply,
        )

    def _finish(
        self,
        title: str,
        reply: str,
        ok: bool = True,
        push_reply: bool = False,
        extra: dict[str, Any] | None = None,
        *,
        color: str | None = None,
        fields: list[tuple[str, str]] | None = None,
        action_buttons: list[dict[str, Any]] | None = None,
        footer_note: str | None = None,
    ) -> dict[str, Any]:
        if push_reply:
            self.notifier.send_command_reply(
                title,
                reply,
                ok=ok,
                fields=fields,
                action_buttons=action_buttons,
                footer_note=footer_note,
            )
        res: dict[str, Any] = {
            "ok": ok,
            "title": title,
            "reply": reply,
            "color": color or ("green" if ok else "orange"),
            "fields": fields,
            "action_buttons": action_buttons,
            "footer_note": footer_note,
        }
        if extra:
            res.update(extra)
        return res

    @staticmethod
    def _help_text() -> str:
        return (
            "**💬 自然语言直接提问**（只读查真数据）\n"
            "- 问巡检：`看看服务器现在负载和容器正常吗？`\n"
            "- 问排障：`最近一次故障是什么原因？` / `遇到 OOM 怎么查？`\n"
            "- 问修复：`帮我把刚才那个故障修了吧`（弹出确认按钮）\n\n"
            "**⚡ 常用快捷指令**\n"
            "- `状态` ｜ `活跃` ｜ `详情 <事件ID>` ｜ `审计`\n"
            "- `开启自愈` ｜ `关闭自愈` ｜ `清理历史 7`（或 `0`）｜ `绑定本群`"
        )

    def _detect_natural_mutation_intent(
        self, text: str, push_reply: bool
    ) -> dict[str, Any] | None:
        """
        识别口语化的平台策略/维护变更请求（如「帮我关闭自愈功能」「清空历史记录」）：
        不直接变更生产配置，而是毫秒级弹出带二次确认弹窗的飞书交互卡片按钮供人工点击确认。
        """
        t = text.strip()
        is_pure_question = (
            any(q in t for q in ("吗", "么", "是否", "开了没", "关了没", "什么状态", "怎样", "如何"))
            and not any(v in t for v in ("帮我", "请", "把", "给我", "马上", "立刻"))
        )

        # 1) 口语开启/关闭自动自愈
        if "自愈" in t and not is_pure_question:
            want_off = any(k in t for k in ("关", "停", "禁", "取消", "不要", "别开"))
            want_on = any(k in t for k in ("开", "启", "恢复", "打开", "允许"))
            if want_off or want_on:
                target_enabled = False if want_off else True
                cur_txt = "✅ 已开启" if self.cfg.auto_remediate_l1 else "⏸️ 已关闭"
                tgt_txt = "✅ 开启" if target_enabled else "⏸️ 关闭"
                if self.cfg.auto_remediate_l1 == target_enabled:
                    return self._finish(
                        "ℹ️ 当前已是目标状态",
                        f"AI 自动自愈当前已处于 **{cur_txt}** 状态，无需重复变更。",
                        ok=True,
                        push_reply=push_reply,
                        color="blue",
                    )
                desc = (
                    "开启后，白名单内的低风险清理与托管容器恢复将由 AI 自动执行并复检。"
                    if target_enabled
                    else "关闭后，后续故障将仅推送诊断与审批按钮，等待你点击确认后再执行。"
                )
                return self._finish(
                    f"⚡ 待确认变更 · {'开启' if target_enabled else '关闭'} AI 自动自愈",
                    f"{desc}\n请点击下方按钮确认生效。",
                    ok=True,
                    push_reply=push_reply,
                    color="orange",
                    fields=[("当前状态", cur_txt), ("目标状态", tgt_txt)],
                    action_buttons=build_toggle_auto_buttons(target_enabled),
                    footer_note="安全红线 · 口语变更需点击确认后生效",
                    extra={"intent": "toggle_auto", "target_enabled": target_enabled},
                )

        # 2) 口语清理历史记录/旧日志
        if (
            any(k in t for k in ("清理", "清空", "删", "清除"))
            and any(k in t for k in ("历史", "记录", "旧日志", "旧数据", "归档"))
            and not is_pure_question
        ):
            m = re.search(r"(\d+)\s*天", t)
            if m:
                days = int(m.group(1))
            elif any(k in t for k in ("清空", "全部", "所有", "0")):
                days = 0
            else:
                days = 7
            return self._finish(
                f"⚡ 待确认变更 · 清理历史数据（保留 {days} 天）",
                "将安全清理超期**已闭环**事件/告警/旧日志并回收 SQLite 空间（活跃故障不受影响）。\n请点击下方按钮确认执行。",
                ok=True,
                push_reply=push_reply,
                color="orange",
                fields=[("保留策略", f"`{days} 天`"), ("活跃故障", "完整保留不删除")],
                action_buttons=build_prune_buttons(days),
                footer_note="安全红线 · 口语变更需点击确认后生效",
                extra={"intent": "prune", "days": days},
            )

        return None

    def _cmd_ai_chat(self, question: str, push_reply: bool) -> dict[str, Any]:
        """轨道 2：自然语言只读运维对话，若识别到修复意图且有待处置提案则自动附带一键审批按钮。"""
        stats = self.db.get_dashboard_stats()
        active_incs = self.db.list_incidents(limit=3, active_only=True)
        pending_rems = self.db.list_pending_remediations()
        recent_incs = self.db.list_incidents(limit=3)

        # 预先判断本次回复是否会附带交互按钮，同步告知大模型避免无按钮时空口提示“点击下方按钮”
        q_low = question.lower()
        wants_action = any(k in q_low for k in REPAIR_INTENT_KEYWORDS)
        actionable_pending = [
            p for p in pending_rems if p.get("action") != "manual_escalation"
        ]
        target_prop: dict[str, Any] | None = None
        if actionable_pending:
            for p in actionable_pending:
                if p["id"].lower() in q_low:
                    target_prop = p
                    break
            if target_prop is None and wants_action:
                target_prop = actionable_pending[0]

        ctx = {
            "will_attach_action_buttons": bool(target_prop),
            "stats": {
                "active_incidents": stats["active_incidents"],
                "resolved_incidents": stats["resolved_incidents"],
                "pending_approvals": stats["pending_approvals"],
                "noise_reduction_rate": stats["noise_reduction_rate"],
                "avg_mttr_seconds": stats["avg_mttr_seconds"],
                "auto_remediate_l1": self.cfg.auto_remediate_l1,
            },
            "active_incidents": [
                {
                    "id": i["id"],
                    "service": i["service"],
                    "severity": i["severity"],
                    "status": i["status"],
                    "summary": (i.get("diagnosis") or {}).get("summary") or i["title"],
                }
                for i in active_incs
            ],
            "pending_proposals": [
                {
                    "id": p["id"],
                    "incident_id": p["incident_id"],
                    "action": p["action"],
                    "target": p["target"],
                    "risk_level": p["risk_level"],
                }
                for p in pending_rems[:3]
            ],
            "recent_incidents": [
                {
                    "id": i["id"],
                    "service": i["service"],
                    "status": i["status"],
                    "mttr_seconds": i.get("mttr_seconds"),
                    "summary": (i.get("diagnosis") or {}).get("summary") or i["title"],
                }
                for i in recent_incs
            ],
        }

        ai_res = self.agent.chat_answer(question, ctx)  # type: ignore[union-attr]
        answer = ai_res["answer"]
        tools_used = ai_res.get("tools_used") or []

        if target_prop is None and actionable_pending:
            for p in actionable_pending:
                if p["id"] in answer:
                    target_prop = p
                    break

        fields: list[tuple[str, str]] | None = None
        buttons: list[dict[str, Any]] | None = None
        color = "blue"
        title = "🤖 OpsPilot 运维助手"

        if target_prop:
            act_label = ACTION_METADATA.get(target_prop["action"], {}).get(
                "label", target_prop["action"]
            )
            title = f"⚡ 待确认操作 · {target_prop['id']}"
            color = "orange"
            fields = [
                ("建议动作", f"[{target_prop['risk_level']}] {act_label}"),
                ("目标对象", f"`{target_prop['target']}`"),
            ]
            buttons = build_proposal_action_buttons(target_prop)

        footer_parts: list[str] = []
        if tools_used:
            footer_parts.append(f"🔍 已实时只读取证：{', '.join(tools_used)}")
        if target_prop:
            footer_parts.append("点击上方按钮即可安全执行并自动复检")
        else:
            footer_parts.append("只读问答模式 · 绝不越权变更生产环境")

        return self._finish(
            title,
            answer,
            ok=True,
            push_reply=push_reply,
            color=color,
            fields=fields,
            action_buttons=buttons,
            footer_note=" ｜ ".join(footer_parts),
            extra={"ai_chat": True, "tools_used": tools_used},
        )

    def _cmd_stats(self, push_reply: bool) -> dict[str, Any]:
        s = self.db.get_dashboard_stats()
        mttr = f"{s['avg_mttr_seconds']}s" if s["avg_mttr_seconds"] is not None else "暂无"
        auto_txt = "✅ 已开启" if self.cfg.auto_remediate_l1 else "⏸️ 已关闭"
        fields = [
            ("告警降噪率", f"**`{s['noise_reduction_rate']}%`**（抑 {s['suppressed_alerts']}/{s['total_firing_alerts']}）"),
            ("活跃 / 已闭环", f"`{s['active_incidents']}` / `{s['resolved_incidents']}`"),
            ("自愈 / 人工", f"`{s['auto_remediated_count']}` / `{s['manual_remediated_count']}`"),
            ("平均 MTTR", f"`{mttr}`"),
            ("AI 引擎", f"`{self.cfg.llm_model}`"),
            ("自动自愈", auto_txt),
        ]
        body = (
            f"告警降噪率 `{s['noise_reduction_rate']}%` ｜ 待处置提案 `{s['pending_approvals']}` 条 ｜ "
            f"托管容器：`{', '.join(self.cfg.managed_containers)}`"
        )
        return self._finish(
            "📊 OpsPilot 运行总览",
            body,
            ok=True,
            push_reply=push_reply,
            color="blue",
            fields=fields,
            extra={"stats": s},
        )

    def _cmd_active(self, push_reply: bool) -> dict[str, Any]:
        items = self.db.list_incidents(limit=8, active_only=True)
        if not items:
            return self._finish(
                "✅ 当前无活跃故障",
                "活跃故障为 **0 条**，全部服务健康运行中。",
                ok=True,
                push_reply=push_reply,
                color="green",
                extra={"count": 0},
            )
        lines = []
        first_actionable: dict[str, Any] | None = None
        for inc in items:
            rems = self.db.list_remediations(incident_id=inc["id"], limit=1)
            rem = rems[0] if rems else None
            diag = inc.get("diagnosis") or {}
            if first_actionable is None and rem and rem["status"] == "pending_approval" and rem["action"] != "manual_escalation":
                first_actionable = rem
            tag = f"`{rem['id']}`" if rem else f"`{inc['status']}`"
            lines.append(
                f"- **`{inc['id']}`** [{inc['severity'].upper()}] {inc['service']} · {tag}\n"
                f"  {_clip(diag.get('summary') or inc['title'], 75)}"
            )
        buttons = build_proposal_action_buttons(first_actionable) if len(items) == 1 and first_actionable else None
        footer = "点击下方按钮可直接处置当前故障" if buttons else "发送 详情 <事件ID> 查看证据链"
        return self._finish(
            f"🚨 当前活跃故障（{len(items)} 条）",
            "\n".join(lines),
            ok=True,
            push_reply=push_reply,
            color="orange",
            action_buttons=buttons,
            footer_note=footer,
            extra={"count": len(items)},
        )

    def _cmd_show(self, inc_id: str | None, push_reply: bool) -> dict[str, Any]:
        if not inc_id:
            items = self.db.list_incidents(limit=1)
            if not items:
                return self._finish("暂无故障记录", "当前数据库无故障记录。", ok=False, push_reply=push_reply)
            inc_id = items[0]["id"]
        inc = self.db.get_incident(inc_id)
        if not inc:
            return self._finish("未找到事件", f"未找到事件 `{inc_id}`。", ok=False, push_reply=push_reply)
        diag = inc.get("diagnosis") or {}
        traces = diag.get("tool_traces") or []
        ev_txt = "\n".join(f"- {_clip(e, 75)}" for e in (diag.get("evidence") or [])[:3]) or "- 暂无"
        tool_names = ", ".join(t["tool"] for t in traces[:6]) or "无"
        rems = self.db.list_remediations(incident_id=inc["id"], limit=1)
        buttons = build_proposal_action_buttons(rems[0]) if rems else None
        fields = [
            ("服务", f"`{inc['service']}`"),
            ("状态", f"`{inc['status']}` · {inc['severity'].upper()}"),
        ]
        body = f"**根因**：{_clip(diag.get('root_cause') or inc['title'], 140)}\n**证据链**：\n{ev_txt}"
        return self._finish(
            f"🔎 故障详情 · {inc['id']}",
            body,
            ok=True,
            push_reply=push_reply,
            color="blue",
            fields=fields,
            action_buttons=buttons or None,
            footer_note=f"只读取证工具（{len(traces)} 步）：{tool_names}",
        )

    def _cmd_approve(
        self, rem_id: str | None, comment: str, operator: str, push_reply: bool
    ) -> dict[str, Any]:
        if not rem_id:
            pending = self.db.list_pending_remediations()
            if not pending:
                return self._finish("无待审批提案", "当前没有待处置的修复提案。", ok=False, push_reply=push_reply)
            if len(pending) > 1:
                ids = "\n".join(f"- `{p['id']}`（{p['action']} → {p['target']}）" for p in pending[:5])
                return self._finish(
                    "请指定具体提案 ID",
                    f"当前有 {len(pending)} 条待处置提案，请指定 ID（如 `执行 {pending[0]['id']}`）：\n{ids}",
                    ok=False,
                    push_reply=push_reply,
                )
            rem_id = pending[0]["id"]

        try:
            updated = self.remediator.approve_and_execute(
                proposal_id=rem_id,
                operator=operator,
                comment=comment,
                is_auto=False,
            )
        except ValueError as exc:
            return self._finish("执行被拒绝", f"❌ {exc}", ok=False, push_reply=push_reply)

        inc = self.db.get_incident(updated["incident_id"]) or {}
        st = updated["status"]
        ok = st == "succeeded"
        title = (
            f"✅ 修复成功 · {updated['action']}"
            if ok
            else (f"🛡️ 护栏拦截 · {updated['id']}" if st == "blocked_guardrail" else f"❌ 修复失败 · {updated['id']}")
        )
        fields = [
            ("提案 / 事件", f"`{updated['id']}` / `{updated['incident_id']}`"),
            ("状态 / MTTR", f"`{inc.get('status', '-')}` · `{inc.get('mttr_seconds') or '-'}s`"),
        ]
        body = f"**执行**：{_clip(updated.get('execution_output'), 95)}"
        if updated.get("post_check_detail"):
            body += f"\n**复检**：`{updated.get('post_check_status')}` — {_clip(updated.get('post_check_detail'), 85)}"
        return self._finish(
            title,
            body,
            ok=ok,
            push_reply=push_reply,
            fields=fields,
            footer_note=f"操作人：{operator}",
            extra={"remediation": updated, "incident": inc},
        )

    def _cmd_reject(
        self, rem_id: str | None, comment: str, operator: str, push_reply: bool
    ) -> dict[str, Any]:
        if not rem_id:
            return self._finish("参数缺失", "用法：`驳回 <提案ID> [原因]`", ok=False, push_reply=push_reply)
        try:
            updated = self.remediator.reject_proposal(rem_id, operator=operator, comment=comment)
        except ValueError as exc:
            return self._finish("驳回失败", f"❌ {exc}", ok=False, push_reply=push_reply)
        fields = [
            ("提案编号", f"`{updated['id']}`"),
            ("关联事件", f"`{updated['incident_id']}`"),
        ]
        body = f"已否决该提案（原因：{_clip(comment, 70)}），未执行任何生产变更。"
        return self._finish(
            f"🚫 已驳回提案 · {updated['id']}",
            body,
            ok=True,
            push_reply=push_reply,
            color="grey",
            fields=fields,
            footer_note=f"操作人：{operator} ｜ 人工修复后可回复：结单 {updated['incident_id']}",
            extra={"remediation": updated},
        )

    def _cmd_resolve(
        self, inc_id: str | None, comment: str, operator: str, push_reply: bool
    ) -> dict[str, Any]:
        if not inc_id:
            return self._finish("参数缺失", "用法：`结单 <事件ID> [备注]`", ok=False, push_reply=push_reply)
        inc = self.db.get_incident(inc_id)
        if not inc:
            return self._finish("未找到事件", f"未找到事件 `{inc_id}`。", ok=False, push_reply=push_reply)
        now = time.time()
        mttr = round(max(1.0, now - inc["created_at"]), 1)
        updated = self.db.update_incident(
            inc_id, status="resolved", resolved_at=now, mttr_seconds=mttr, updated_at=now
        )
        self.db.add_audit_log(
            actor=operator,
            event_type="incident_resolved",
            incident_id=inc_id,
            detail=f"经 ChatOps 群聊手动结单，MTTR = {mttr}s。备注：{comment}",
        )
        return self._finish(
            f"✅ 已手动结单 · {inc_id}",
            f"备注：{_clip(comment, 80)}",
            ok=True,
            push_reply=push_reply,
            fields=[("事件编号", f"`{inc_id}`"), ("实测 MTTR", f"**`{mttr}s`**")],
            footer_note=f"操作人：{operator}",
            extra={"incident": updated},
        )

    def _cmd_audit(self, arg: str | None, push_reply: bool) -> dict[str, Any]:
        if arg and arg.upper().startswith("INC-"):
            inc_id = arg.upper()
            rows = self.db.list_audit_logs(incident_id=inc_id, limit=10)
            title = f"📜 审计时间线 · {inc_id}"
        else:
            limit = int(arg) if (arg and arg.isdigit()) else 6
            rows = self.db.list_audit_logs(limit=max(1, min(limit, 15)))
            title = f"📜 最近审计日志（{len(rows)} 条）"
        if not rows:
            return self._finish(title, "暂无审计记录。", ok=True, push_reply=push_reply, color="blue")
        lines = []
        for r in rows:
            ts = datetime.datetime.fromtimestamp(r["created_at"]).strftime("%m-%d %H:%M:%S")
            lines.append(f"- `{ts}` **[{r['event_type']}]** {_clip(r['detail'], 68)}")
        return self._finish(title, "\n".join(lines), ok=True, push_reply=push_reply, color="blue")

    def _cmd_toggle_auto(self, enabled: bool, operator: str, push_reply: bool) -> dict[str, Any]:
        self.cfg.auto_remediate_l1 = enabled
        self.db.add_audit_log(
            actor=operator,
            event_type="policy_updated",
            detail=f"经 ChatOps 切换 AI 自动自愈开关：auto_remediate_l1={enabled}",
        )
        txt = (
            "白名单内的低风险清理与托管容器恢复将由 **AI 自动执行并复检**。"
            if enabled
            else "后续故障将仅推送诊断卡片与**审批按钮**，等待人工点击确认后再执行。"
        )
        return self._finish(
            "⚙️ 自动自愈已开启" if enabled else "⏸️ 自动自愈已关闭",
            txt,
            ok=True,
            push_reply=push_reply,
            color="green" if enabled else "orange",
            footer_note=f"操作人：{operator}",
        )

    def _cmd_prune(self, days_arg: str | None, operator: str, push_reply: bool) -> dict[str, Any]:
        if days_arg is None or not days_arg.isdigit():
            return self._finish(
                "请指定保留天数",
                "示例：`清理历史 7`（清 7 天前）或 `清理历史 0`（清全部已闭环，不删活跃故障）。",
                ok=False,
                push_reply=push_reply,
            )
        days = int(days_arg)
        res = self.db.prune_history(older_than_days=days)
        self.db.add_audit_log(
            actor=operator,
            event_type="history_pruned",
            detail=(
                f"经 ChatOps 清理历史数据（保留={days}天）：清理已闭环事件 {res['deleted_incidents']} 条、"
                f"原始告警 {res['deleted_raw_alerts']} 条、审计日志 {res['deleted_audit_logs']} 条"
            ),
        )
        fields = [
            ("已闭环事件", f"清理 `{res['deleted_incidents']}` 条"),
            ("原始告警", f"清理 `{res['deleted_raw_alerts']}` 条"),
            ("旧修复提案", f"清理 `{res['deleted_remediations']}` 条"),
            ("旧审计日志", f"清理 `{res['deleted_audit_logs']}` 条"),
        ]
        return self._finish(
            f"🧹 历史清理完成（保留 {days} 天）",
            "已完成 SQLite `VACUUM` 空间回收，当前活跃故障已完整保留。",
            ok=True,
            push_reply=push_reply,
            color="green",
            fields=fields,
            extra=res,
        )
