import json
import logging
import threading
import time
from typing import Any

import httpx

from app.remediation.executor import ACTION_METADATA

logger = logging.getLogger("opspilot.notify")

FEISHU_API_BASE = "https://open.feishu.cn/open-apis"


def clip_text(text: str | None, limit: int = 90) -> str:
    """将长句裁剪为简洁易读的一行摘要，避免群卡片文字堆叠。"""
    clean = " ".join((text or "").split())
    if len(clean) <= limit:
        return clean
    return clean[: max(10, limit - 1)].rstrip() + "…"


def parse_feishu_text_content(raw_content: str | None) -> str:
    """解析飞书消息 content 字段（兼容 JSON `{\"text\": \"...\"}` 与纯文本）。"""
    text = raw_content or ""
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and "text" in parsed:
            return str(parsed["text"])
    except Exception:
        pass
    return text


def _confirm_button(
    *,
    label: str,
    btn_type: str,
    value: dict[str, Any],
    confirm_title: str,
    confirm_text: str,
) -> dict[str, Any]:
    return {
        "tag": "button",
        "text": {"tag": "plain_text", "content": label},
        "type": btn_type,
        "value": value,
        "confirm": {
            "title": {"tag": "plain_text", "content": confirm_title},
            "text": {"tag": "plain_text", "content": confirm_text},
        },
    }


def build_proposal_action_buttons(proposal: dict[str, Any] | None) -> list[dict[str, Any]]:
    """为待处置白名单修复提案生成飞书交互式确认/驳回按钮（内置防误触二次确认弹窗）。"""
    if not proposal or proposal.get("status") != "pending_approval":
        return []
    act = proposal.get("action") or ""
    if act == "manual_escalation":
        return []

    rem_id = proposal["id"]
    inc_id = proposal["incident_id"]
    target = proposal.get("target") or ""
    act_label = ACTION_METADATA.get(act, {}).get("label", act)

    return [
        _confirm_button(
            label="✅ 确认执行修复",
            btn_type="primary",
            value={"op": "approve", "rem_id": rem_id, "inc_id": inc_id, "action": act, "target": target},
            confirm_title="确认执行安全修复？",
            confirm_text=f"将按白名单执行「{act_label}」（{act} → {target}），执行后自动健康复检并闭环。",
        ),
        _confirm_button(
            label="❌ 驳回提案",
            btn_type="danger",
            value={"op": "reject", "rem_id": rem_id, "inc_id": inc_id},
            confirm_title="确认驳回修复提案？",
            confirm_text=f"将否决提案 {rem_id} 并记录审计日志，不执行任何生产变更。",
        ),
    ]


def build_toggle_auto_buttons(enabled: bool) -> list[dict[str, Any]]:
    """为自然语言触发的自动自愈开关变更生成确认/取消交互按钮。"""
    desc = (
        "开启后，托管白名单（MANAGED_CONTAINERS）内的无状态业务容器异常将由 AI 自动重启并复检。"
        if enabled
        else "关闭后，后续故障将仅推送诊断方案与审批按钮，等待人工点击确认后再执行。"
    )
    return [
        _confirm_button(
            label="✅ 确认开启自动自愈" if enabled else "⏸️ 确认关闭自动自愈",
            btn_type="primary" if enabled else "danger",
            value={"op": "toggle_auto", "enabled": enabled},
            confirm_title=f"确认{'开启' if enabled else '关闭'} AI 自动自愈？",
            confirm_text=desc,
        ),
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
        _confirm_button(
            label=f"🧹 确认清理历史（保留 {days} 天）",
            btn_type="danger",
            value={"op": "prune", "days": days},
            confirm_title="确认清理已闭环历史数据？",
            confirm_text=f"将安全清理 {days} 天前的已闭环事件/告警/旧日志并回收空间，正在处理的活跃故障不受影响。",
        ),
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
    - 顶部彩色标题栏 + 可选双列对齐字段网格 + 精简 Markdown 主体 + 可选交互按钮 + 灰字注脚
    """
    elements: list[dict[str, Any]] = []

    if fields:
        elements.append(
            {
                "tag": "div",
                "fields": [
                    {
                        "is_short": True,
                        "text": {"tag": "lark_md", "content": f"**{k}**\n{v}"},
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
    """飞书企业自建应用轻量化 Open API 客户端（统一鉴权缓存、发卡、原消息回复与原地更新）。"""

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
            self._token_expire_at = now + int(data.get("expire") or 7200)
            return self._token

    def _call_api(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        action_desc: str,
    ) -> dict[str, Any] | None:
        try:
            token = self.get_tenant_access_token()
            headers = {"Authorization": f"Bearer {token}"}
            with httpx.Client(timeout=8.0) as client:
                fn = getattr(client, method.lower())
                kwargs: dict[str, Any] = {"headers": headers}
                if params is not None:
                    kwargs["params"] = params
                if payload is not None:
                    kwargs["json"] = payload
                resp = fn(f"{FEISHU_API_BASE}{path}", **kwargs)
                resp.raise_for_status()
                data = resp.json()
            if data.get("code") not in (0, None):
                logger.warning("飞书应用%s被拒: %s", action_desc, data)
                return None
            return data
        except Exception as exc:
            logger.warning("飞书应用%s异常: %s", action_desc, exc)
            return None

    def discover_first_chat_id(self) -> str | None:
        """查询机器人所在群列表，自动发现第一个群聊 chat_id（需具备群列表读取权限时生效）。"""
        data = self._call_api(
            "get", "/im/v1/chats", params={"page_size": 20}, action_desc="自动发现群聊"
        )
        items = ((data or {}).get("data") or {}).get("items") or []
        if items and items[0].get("chat_id"):
            return str(items[0]["chat_id"])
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
                title, markdown_body, color,
                fields=fields, action_buttons=action_buttons, footer_note=footer_note,
            ),
            ensure_ascii=False,
        )
        ok = self._call_api(
            "post",
            "/im/v1/messages",
            params={"receive_id_type": "chat_id"},
            payload={"receive_id": chat_id, "msg_type": "interactive", "content": card_json},
            action_desc=f"发卡到群 {chat_id}",
        ) is not None
        if ok:
            logger.info("已通过飞书应用机器人推送卡片到会话 %s：%s", chat_id, title)
        return ok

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
                title, markdown_body, color,
                fields=fields, action_buttons=action_buttons, footer_note=footer_note,
            ),
            ensure_ascii=False,
        )
        ok = self._call_api(
            "post",
            f"/im/v1/messages/{message_id}/reply",
            payload={"msg_type": "interactive", "content": card_json},
            action_desc=f"回复消息 {message_id}",
        ) is not None
        if ok:
            logger.info("已通过飞书应用机器人回复消息 %s：%s", message_id, title)
        return ok

    def update_card_message(self, message_id: str, card_dict: dict[str, Any]) -> bool:
        """原地刷新已发送的飞书交互卡片（用于点击审批后回写最终复检结果）。"""
        return (
            self._call_api(
                "patch",
                f"/im/v1/messages/{message_id}",
                payload={"content": json.dumps(card_dict, ensure_ascii=False)},
                action_desc=f"原地更新卡片 {message_id}",
            )
            is not None
        )
