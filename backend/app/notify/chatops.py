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
from typing import Any

import httpx

from app.config import Settings
from app.db.database import Database
from app.models import DiagnosisReport
from app.remediation.executor import ACTION_METADATA, RemediationEngine

logger = logging.getLogger("opspilot.notify")

FEISHU_API_BASE = "https://open.feishu.cn/open-apis"


def build_feishu_card(title: str, markdown_body: str, color: str = "blue") -> dict[str, Any]:
    """构造飞书交互式彩色卡片结构（群 Webhook 与企业自建应用 Open API 共用）。"""
    return {
        "config": {"wide_screen_mode": True},
        "header": {
            "title": {"tag": "plain_text", "content": title},
            "template": color,
        },
        "elements": [
            {"tag": "markdown", "content": markdown_body},
        ],
    }


class FeishuAppClient:
    """飞书企业自建应用轻量化 Open API 客户端（统一负责发告警卡片、原消息回复与自动发现群聊）。"""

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

    def send_card_to_chat(self, chat_id: str, title: str, markdown_body: str, color: str = "blue") -> bool:
        card_json = json.dumps(build_feishu_card(title, markdown_body, color), ensure_ascii=False)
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
        self, message_id: str, title: str, markdown_body: str, color: str = "blue"
    ) -> bool:
        card_json = json.dumps(build_feishu_card(title, markdown_body, color), ensure_ascii=False)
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
    全平台出站通知器：支持飞书应用机器人（推荐 · 长连接统一发卡）、飞书/钉钉/企微 Webhook。
    覆盖：1) 故障 AI 诊断与建议方案推送  2) 恢复闭环与 MTTR 回执  3) 群聊指令执行回执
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
    ) -> bool:
        """飞书长连接收到用户消息后，优先直接回复原消息卡片，失败时回退至同会话发卡或 Webhook。"""
        color = "green" if ok else "orange"
        if self.feishu_app is not None:
            if message_id and self.feishu_app.reply_card_to_message(message_id, title, markdown_body, color):
                return True
            if chat_id and self.feishu_app.send_card_to_chat(chat_id, title, markdown_body, color):
                return True
        return self._post_card(title, markdown_body, color=color)

    def _post_card(self, title: str, markdown_body: str, color: str = "blue") -> bool:
        # 优先使用统一的飞书企业自建应用机器人发卡（单机器人兼顾收指令与主动推告警）
        if self.feishu_app is not None:
            chat_id = self.resolve_feishu_chat_id()
            if chat_id:
                if self.feishu_app.send_card_to_chat(chat_id, title, markdown_body, color):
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
                "card": build_feishu_card(title, markdown_body, color),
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
                # 飞书 / 钉钉 / 企业微信在触发关键词、加签或限流拦截时仍可能返回 HTTP 200，需校验业务错误码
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
        evidence_lines = "\n".join(f"- {e}" for e in (report.evidence or [])[:3]) or "- 详见详情指令"
        sops = ", ".join(report.matched_sops) if report.matched_sops else "无"

        if auto_done and proposal:
            title = f"✅ [AI 已自动自愈] {incident['service']} · {incident['id']}"
            color = "green"
            mttr = incident.get("mttr_seconds") or "-"
            body = (
                f"**事件级别**：`{sev}` ｜ **收敛告警**：{incident['raw_alert_count']} 条（{', '.join(incident['alert_names'])}）\n"
                f"**故障摘要**：{report.summary}\n"
                f"**根因定位**：{report.root_cause}\n"
                f"**核心证据**：\n{evidence_lines}\n"
                f"**自愈执行**：`{proposal['action']}` → {proposal.get('execution_output')}\n"
                f"**健康复检**：`{proposal.get('post_check_status')}` — {proposal.get('post_check_detail')}\n"
                f"**闭环 MTTR**：`{mttr}s` ｜ 命中 SOP：`{sops}`"
            )
            return self._post_card(title, body, color=color)

        color = "red" if sev == "CRITICAL" else "orange"
        title = f"🚨 [{sev} 待处置] {incident['service']} · {incident['id']}"

        action_block = ""
        if proposal:
            act = proposal["action"]
            act_label = ACTION_METADATA.get(act, {}).get("label", act)
            native_cmd = native_command_for(act, proposal["target"], self.cfg.host_project_dir)
            if proposal.get("status") == "blocked_guardrail":
                action_block = (
                    f"**护栏拦截**：{proposal.get('execution_output')}\n"
                    f"**原生参考命令**：`{native_cmd}`\n"
                    f"**操作指引**：人工处理后回复 `结单 {incident['id']}`"
                )
            elif act == "manual_escalation":
                action_block = (
                    f"**建议方案**：`[{proposal['risk_level']}]` {act_label}（高危红线，需人工介入）\n"
                    f"**原生排查命令**：`{native_cmd}`\n"
                    f"**操作指引**：人工排查修复后回复 `结单 {incident['id']}`"
                )
            else:
                action_block = (
                    f"**建议方案**：`[{proposal['risk_level']}]` {act_label}（`{act}` → `{proposal['target']}`）\n"
                    f"**对应原生命令**：`{native_cmd}`\n"
                    f"**快捷指挥 AI 修复**：觉得方案没问题，直接在群里回复 **`执行 {proposal['id']}`**（免登服务器，自动复检闭环）\n"
                    f"**其他操作**：回复 `驳回 {proposal['id']} 原因` ｜ `详情 {incident['id']}`"
                )

        body = (
            f"**收敛告警**：{incident['raw_alert_count']} 条（{', '.join(incident['alert_names'])}）\n"
            f"**故障摘要**：{report.summary}\n"
            f"**根因定位**：{report.root_cause}\n"
            f"**核心证据**：\n{evidence_lines}\n"
            f"**命中 SOP**：`{sops}` ｜ **推理耗时**：{round(report.diagnosis_duration_ms / 1000.0, 1)}s\n"
            f"---\n"
            f"{action_block}"
        )
        return self._post_card(title, body, color=color)

    def send_resolution_notice(
        self,
        incident: dict[str, Any],
        reason: str,
        post_check_detail: str = "",
    ) -> bool:
        title = f"✅ [已恢复闭环] {incident['service']} · {incident['id']}"
        mttr = incident.get("mttr_seconds")
        mttr_str = f"{mttr} 秒" if mttr is not None else "-"
        body = (
            f"**事件摘要**：{incident.get('title')}\n"
            f"**恢复说明**：{reason}\n"
            + (f"**健康复检**：{post_check_detail}\n" if post_check_detail else "")
            + f"**实测 MTTR**：`{mttr_str}`"
        )
        return self._post_card(title, body, color="green")

    def send_command_reply(self, title: str, markdown_body: str, ok: bool = True) -> bool:
        return self._post_card(title, markdown_body, color="green" if ok else "orange")


class ChatOpsCommandRouter:
    """
    双向 ChatOps 群聊指令路由引擎：
    支持运维人员直接在飞书/钉钉/企业微信群发一条消息，远程批准 AI 执行安全修复、
    驳回方案、查询详情/状态/审计、开关自动自愈、清理已闭环历史数据。
    """

    def __init__(
        self,
        cfg: Settings,
        db: Database,
        remediator: RemediationEngine,
        notifier: ChatOpsNotifier,
    ):
        self.cfg = cfg
        self.db = db
        self.remediator = remediator
        self.notifier = notifier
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
        # 剥离飞书 @_user_1、钉钉/企微 @机器人 提及前缀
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
            return self._finish("OpsPilot 群聊指令帮助", self._help_text(), ok=True, push_reply=push_reply)

        parts = text.split()
        cmd = parts[0].lower()
        rest = parts[1:]

        if cmd in ("在吗", "你好", "hi", "hello", "ping", "在么"):
            bound = self.notifier.resolve_feishu_chat_id() if self.cfg.feishu_app_enabled else None
            bind_line = f"\n- **告警推送群**：`{bound}`（已绑定）" if bound else ""
            intro = (
                f"✅ **OpsPilot 智能运维助手在线！**\n"
                f"- **AI 引擎**：`{self.cfg.effective_llm_mode}` ({self.cfg.llm_model}) ｜ **自动自愈**：`{'已开启' if self.cfg.auto_remediate_l1 else '已关闭'}`"
                f"{bind_line}\n\n"
                f"{self._help_text()}"
            )
            return self._finish("OpsPilot 运维助手在线", intro, ok=True, push_reply=push_reply)

        if cmd in ("绑定本群", "绑定群", "绑定", "bind"):
            if not chat_id:
                return self._finish(
                    "无法识别会话 ID",
                    "请在飞书群里直接 `@机器人 绑定本群`，或在 `.env` 中设置 `FEISHU_CHAT_ID`。",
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
                "✅ 已绑定当前会话为告警推送目标",
                f"已将当前会话（`{chat_id}`）持久化为 OpsPilot 默认推送目标，后续所有 AI 诊断、自动自愈与恢复闭环卡片都将自动发送到这里。",
                ok=True,
                push_reply=push_reply,
                extra={"chat_id": chat_id},
            )

        if cmd in ("帮助", "help", "?", "指令"):
            return self._finish("OpsPilot 群聊指令帮助", self._help_text(), ok=True, push_reply=push_reply)

        if cmd in ("状态", "总览", "stats", "status"):
            return self._cmd_stats(push_reply)

        if cmd in ("活跃", "告警", "列表", "list", "ls"):
            return self._cmd_active(push_reply)

        if cmd in ("详情", "查看", "show", "detail"):
            return self._cmd_show(rest[0] if rest else None, push_reply)

        if cmd in ("执行", "批准", "修复", "同意", "approve", "exec", "fix"):
            return self._cmd_approve(
                rem_id=rest[0] if rest else None,
                comment=" ".join(rest[1:]) if len(rest) > 1 else "经 ChatOps 群聊消息批准由 AI 执行",
                operator=operator,
                push_reply=push_reply,
            )

        if cmd in ("驳回", "拒绝", "reject"):
            return self._cmd_reject(
                rem_id=rest[0] if rest else None,
                comment=" ".join(rest[1:]) if len(rest) > 1 else "经 ChatOps 群聊评估驳回提案",
                operator=operator,
                push_reply=push_reply,
            )

        if cmd in ("结单", "关闭", "resolve", "close"):
            return self._cmd_resolve(
                inc_id=rest[0] if rest else None,
                comment=" ".join(rest[1:]) if len(rest) > 1 else "经 ChatOps 群聊手动结单",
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

        return self._finish(
            "未识别的群聊指令",
            f"未识别指令：`{text}`\n\n{self._help_text()}",
            ok=False,
            push_reply=push_reply,
        )

    def _finish(
        self, title: str, reply: str, ok: bool = True, push_reply: bool = False, extra: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if push_reply:
            self.notifier.send_command_reply(title, reply, ok=ok)
        res: dict[str, Any] = {"ok": ok, "title": title, "reply": reply}
        if extra:
            res.update(extra)
        return res

    @staticmethod
    def _help_text() -> str:
        return (
            "直接回复以下任一指令即可远程操控 OpsPilot（免登服务器）：\n"
            "- **`执行 <提案ID>`**（或 `修复`）：批准 AI 安全执行白名单修复 + 自动复检闭环\n"
            "- **`驳回 <提案ID> [原因]`**：否决不合适的 AI 方案并记录审计日志\n"
            "- **`结单 <事件ID> [备注]`**：手动兜底关闭压测单或人工处理单并算 MTTR\n"
            "- **`活跃`** / **`状态`**：查看当前活跃故障或降噪率/MTTR 运行总览\n"
            "- **`详情 <事件ID>`** / **`审计 [事件ID]`**：查看 AI 证据链或专属审计日志\n"
            "- **`开启自愈`** / **`关闭自愈`**：动态开关白名单 AI 自动自愈\n"
            "- **`清理历史 <天数>`**：安全清理超期已闭环记录并回收空间（如 `清理历史 7` 或 `清理历史 0`）\n"
            "- **`绑定本群`**：将当前飞书群设为默认告警与 AI 诊断推送目标"
        )

    def _cmd_stats(self, push_reply: bool) -> dict[str, Any]:
        s = self.db.get_dashboard_stats()
        mttr = f"{s['avg_mttr_seconds']}s" if s["avg_mttr_seconds"] is not None else "暂无"
        auto_txt = "已开启" if self.cfg.auto_remediate_l1 else "已关闭"
        body = (
            f"- **AI 引擎**：`{self.cfg.effective_llm_mode}` ({self.cfg.llm_model})\n"
            f"- **告警降噪率**：`{s['noise_reduction_rate']}%`（抑制 {s['suppressed_alerts']}/{s['total_firing_alerts']} 条）\n"
            f"- **故障事件**：活跃 `{s['active_incidents']}` ｜ 已闭环 `{s['resolved_incidents']}` ｜ 待处置 `{s['pending_approvals']}`\n"
            f"- **自愈统计**：AI 自动自愈 `{s['auto_remediated_count']}` ｜ 人工/群聊核销 `{s['manual_remediated_count']}`\n"
            f"- **平均诊断 / MTTR**：`{round((s['avg_diagnosis_ms'] or 0) / 1000.0, 1)}s` / `{mttr}`\n"
            f"- **自动自愈开关**：`{auto_txt}`（托管容器：`{', '.join(self.cfg.managed_containers)}`）"
        )
        return self._finish("OpsPilot 运行总览", body, ok=True, push_reply=push_reply, extra={"stats": s})

    def _cmd_active(self, push_reply: bool) -> dict[str, Any]:
        items = self.db.list_incidents(limit=10, active_only=True)
        if not items:
            return self._finish(
                "当前无活跃故障",
                "✅ 当前活跃故障为 **0 条**，系统健康运行中！",
                ok=True,
                push_reply=push_reply,
                extra={"count": 0},
            )
        lines = []
        for inc in items:
            rems = self.db.list_remediations(incident_id=inc["id"], limit=1)
            rem = rems[0] if rems else None
            diag = inc.get("diagnosis") or {}
            hint = f"回复 `执行 {rem['id']}`" if rem and rem["status"] == "pending_approval" else f"状态 `{inc['status']}`"
            lines.append(
                f"- **{inc['id']}** `[{inc['severity'].upper()}]` {inc['service']}（收敛 {inc['raw_alert_count']} 条）\n"
                f"  摘要：{diag.get('summary') or inc['title']}\n"
                f"  操作：{hint}"
            )
        return self._finish(
            f"当前活跃故障（{len(items)} 条）",
            "\n".join(lines),
            ok=True,
            push_reply=push_reply,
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
        trace_txt = "\n".join(f"  {t['step']}. `{t['tool']}` → {t['summary']}" for t in traces[:6]) or "  暂无"
        ev_txt = "\n".join(f"  - {e}" for e in (diag.get("evidence") or [])[:5]) or "  暂无"
        body = (
            f"**服务**：`{inc['service']}` ｜ **级别**：`{inc['severity'].upper()}` ｜ **状态**：`{inc['status']}`\n"
            f"**根因定位**：{diag.get('root_cause') or inc['title']}\n"
            f"**证据链**：\n{ev_txt}\n"
            f"**只读取证工具链（{len(traces)} 步）**：\n{trace_txt}"
        )
        return self._finish(f"故障详情 · {inc['id']}", body, ok=True, push_reply=push_reply)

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
                    f"当前存在 {len(pending)} 条待处置提案，为防误操作请明确指定 ID（例如 `执行 {pending[0]['id']}`）：\n{ids}",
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
            f"✅ [ChatOps 修复成功] {updated['action']} · {updated['id']}"
            if ok
            else (f"🛡️ [安全护栏拦截] {updated['id']}" if st == "blocked_guardrail" else f"❌ [修复执行失败] {updated['id']}")
        )
        body = (
            f"**关联事件**：`{updated['incident_id']}` ｜ **操作人**：`{operator}`\n"
            f"**执行动作**：`{updated['action']}` → `{updated['target']}`\n"
            f"**执行输出**：{updated.get('execution_output')}\n"
            + (
                f"**健康复检**：`{updated.get('post_check_status')}` — {updated.get('post_check_detail')}\n"
                if updated.get("post_check_detail")
                else ""
            )
            + f"**事件状态**：`{inc.get('status', '-')}`"
            + (f" ｜ **MTTR**：`{inc['mttr_seconds']}s`" if inc.get("mttr_seconds") else "")
        )
        return self._finish(title, body, ok=ok, push_reply=push_reply, extra={"remediation": updated, "incident": inc})

    def _cmd_reject(
        self, rem_id: str | None, comment: str, operator: str, push_reply: bool
    ) -> dict[str, Any]:
        if not rem_id:
            return self._finish("参数缺失", "用法：`驳回 <提案ID> [原因]`", ok=False, push_reply=push_reply)
        try:
            updated = self.remediator.reject_proposal(rem_id, operator=operator, comment=comment)
        except ValueError as exc:
            return self._finish("驳回失败", f"❌ {exc}", ok=False, push_reply=push_reply)
        body = (
            f"已否决提案 `{updated['id']}`（关联事件 `{updated['incident_id']}`），原因：{comment}\n"
            f"如已人工修复，可回复 `结单 {updated['incident_id']}` 闭环。"
        )
        return self._finish(f"已驳回提案 · {updated['id']}", body, ok=True, push_reply=push_reply, extra={"remediation": updated})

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
        body = f"事件 `{inc_id}` 已手动关闭，实测 **MTTR = `{mttr}s`**。\n备注：{comment}"
        return self._finish(f"✅ 已手动结单 · {inc_id}", body, ok=True, push_reply=push_reply, extra={"incident": updated})

    def _cmd_audit(self, arg: str | None, push_reply: bool) -> dict[str, Any]:
        if arg and arg.upper().startswith("INC-"):
            inc_id = arg.upper()
            rows = self.db.list_audit_logs(incident_id=inc_id, limit=15)
            title = f"事件审计时间线 · {inc_id}"
        else:
            limit = int(arg) if (arg and arg.isdigit()) else 8
            rows = self.db.list_audit_logs(limit=max(1, min(limit, 20)))
            title = f"最近安全审计日志（{len(rows)} 条）"
        if not rows:
            return self._finish(title, "暂无审计记录。", ok=True, push_reply=push_reply)
        lines = []
        for r in rows:
            ts = datetime.datetime.fromtimestamp(r["created_at"]).strftime("%m-%d %H:%M:%S")
            lines.append(f"- `{ts}` [{r['actor']}/{r['event_type']}] {r['detail']}")
        return self._finish(title, "\n".join(lines), ok=True, push_reply=push_reply)

    def _cmd_toggle_auto(self, enabled: bool, operator: str, push_reply: bool) -> dict[str, Any]:
        self.cfg.auto_remediate_l1 = enabled
        self.db.add_audit_log(
            actor=operator,
            event_type="policy_updated",
            detail=f"经 ChatOps 切换 AI 自动自愈开关：auto_remediate_l1={enabled}",
        )
        txt = (
            "已**开启**白名单 AI 自动自愈（托管无状态容器与低风险清理自动执行，宿主机/未托管服务仍需人工处理）。"
            if enabled
            else "已**关闭** AI 自动自愈（后续故障将仅推送诊断方案，等待群消息 `执行 <提案ID>` 或人工处理）。"
        )
        return self._finish("风控策略已更新", txt, ok=True, push_reply=push_reply)

    def _cmd_prune(self, days_arg: str | None, operator: str, push_reply: bool) -> dict[str, Any]:
        if days_arg is None or not days_arg.isdigit():
            return self._finish(
                "请指定保留天数",
                "用法：`清理历史 <保留天数>`\n- `清理历史 7`：清理 7 天前的已闭环历史与旧日志\n- `清理历史 0`：清空全部已闭环历史（绝不删除活跃故障）",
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
        body = (
            f"已按 **{days} 天保留策略** 完成安全清理并执行 SQLite `VACUUM` 回收空间（活跃故障已完整保留）：\n"
            f"- 清理已闭环事件：`{res['deleted_incidents']}` 条\n"
            f"- 清理原始告警：`{res['deleted_raw_alerts']}` 条\n"
            f"- 清理旧修复提案：`{res['deleted_remediations']}` 条\n"
            f"- 清理旧审计日志：`{res['deleted_audit_logs']}` 条"
        )
        return self._finish("✅ 历史数据清理完成", body, ok=True, push_reply=push_reply, extra=res)
