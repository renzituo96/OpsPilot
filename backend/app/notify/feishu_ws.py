import asyncio
import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.config import Settings
from app.db.database import Database
from app.notify.chatops import (
    ChatOpsCommandRouter,
    ChatOpsNotifier,
    build_feishu_card,
)
from app.remediation.executor import ACTION_METADATA

logger = logging.getLogger("opspilot.feishu_ws")


class FeishuLongConnectionRunner:
    """
    飞书企业自建应用 WebSocket 长连接客户端：
    - 无需公网 IP / 域名 / HTTPS / 开放 8000 端口，主动与飞书建立双向长连接
    - 监听 im.message.receive_v1：支持群聊 @机器人 与单聊私信（双轨快捷指令 + 自然语言只读 AI 问答）
    - 监听 card.action.trigger：支持飞书交互卡片「✅ 确认执行修复 / ❌ 驳回提案」一键点击审批
    - 自动持久化绑定当前会话 chat_id，单机器人统一负责「收指令 + 点按钮审批 + 主动推故障卡片」
    """

    def __init__(
        self,
        cfg: Settings,
        db: Database,
        notifier: ChatOpsNotifier,
        chatops_router: ChatOpsCommandRouter,
    ):
        self.cfg = cfg
        self.db = db
        self.notifier = notifier
        self.chatops_router = chatops_router
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="feishu-cmd")
        self.started: bool = False
        self.last_error: str | None = None

    def process_feishu_event(
        self,
        *,
        event_id: str | None,
        message_id: str | None,
        chat_id: str | None,
        chat_type: str | None,
        sender_open_id: str | None,
        sender_type: str | None,
        message_type: str | None,
        raw_content: str,
    ) -> dict[str, Any] | None:
        """处理单条飞书消息事件（供长连接回调与单元测试共用）。"""
        if sender_type and sender_type.lower() == "app":
            return None

        if self.chatops_router.is_duplicate_event(event_id):
            logger.debug("忽略重复飞书事件 event_id=%s", event_id)
            return {"status": "duplicate_ignored", "event_id": event_id}

        if message_type and message_type != "text":
            logger.debug("忽略非文本飞书消息 message_type=%s", message_type)
            return None

        text = raw_content or ""
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and "text" in parsed:
                text = str(parsed["text"])
        except Exception:
            pass

        newly_bound = False
        if chat_id and not self.cfg.feishu_chat_id:
            saved_chat = self.db.get_state("feishu_default_chat_id")
            saved_type = self.db.get_state("feishu_default_chat_type")
            if not saved_chat or (saved_type != "group" and chat_type == "group"):
                self.db.set_state("feishu_default_chat_id", chat_id)
                self.db.set_state("feishu_default_chat_type", chat_type or "group")
                newly_bound = True
                logger.info("已自动绑定飞书默认推送会话：%s (type=%s)", chat_id, chat_type)

        operator = f"feishu:{sender_open_id or 'sre'}"
        res = self.chatops_router.handle_message(
            raw_text=text,
            operator=operator,
            push_reply=False,
            chat_id=chat_id,
            chat_type=chat_type,
        )

        footer = res.get("footer_note") or ""
        if newly_bound and res.get("chat_id") != chat_id:
            bind_hint = "📌 已自动绑定本群为默认告警推送目标"
            footer = f"{bind_hint} ｜ {footer}" if footer else bind_hint

        self.notifier.reply_feishu_card(
            title=res["title"],
            markdown_body=res["reply"],
            ok=bool(res.get("ok", True)),
            message_id=message_id,
            chat_id=chat_id,
            color=res.get("color"),
            fields=res.get("fields"),
            action_buttons=res.get("action_buttons"),
            footer_note=footer or None,
        )
        return res

    def process_card_action(
        self,
        *,
        event_id: str | None,
        action_value: dict[str, Any],
        operator_open_id: str | None,
        open_message_id: str | None,
        open_chat_id: str | None,
        run_async: bool = True,
    ) -> dict[str, Any]:
        """
        处理飞书卡片按钮点击回调（3 秒内极速响应 toast + 原地卡片更新，耗时修复提交后台线程执行）：
        - op == "approve": 立即返回「执行中」卡片防双击，后台执行修复+复检后原地回写结果
        - op == "reject": 立即驳回提案并原地更新为灰色已驳回卡片
        - op == "toggle_auto": 立即切换 AI 自动自愈开关并原地更新卡片
        - op == "prune": 立即安全清理已闭环历史记录并原地更新卡片
        - op == "cancel": 取消变更，原地更新为灰色已取消卡片
        """
        op = str(action_value.get("op") or "").lower()
        rem_id = str(action_value.get("rem_id") or "").strip()
        operator = f"feishu:{operator_open_id or 'sre'}"

        if op not in ("approve", "reject", "toggle_auto", "prune", "cancel"):
            return {
                "toast_type": "warning",
                "toast_content": "无效的卡片按钮参数",
                "card": None,
            }

        if self.chatops_router.is_duplicate_event(event_id):
            return {
                "toast_type": "info",
                "toast_content": "该操作已受理，请勿重复点击",
                "card": None,
            }

        if op == "cancel":
            label = str(action_value.get("label") or "变更操作")
            cancel_card = build_feishu_card(
                f"🚫 已取消 · {label}",
                "本次操作已取消，未对平台策略或数据产生任何变更。",
                color="grey",
                footer_note=f"操作人：{operator}",
            )
            return {
                "toast_type": "info",
                "toast_content": "已取消操作",
                "card": cancel_card,
            }

        if op == "toggle_auto":
            target_enabled = bool(action_value.get("enabled"))
            res = self.chatops_router._cmd_toggle_auto(
                enabled=target_enabled, operator=operator, push_reply=False
            )
            card = build_feishu_card(
                res["title"],
                res["reply"],
                color=res.get("color") or ("green" if target_enabled else "orange"),
                fields=[
                    ("自动自愈", "✅ 已开启" if target_enabled else "⏸️ 已关闭"),
                    ("操作方式", "飞书卡片一键确认"),
                ],
                footer_note=res.get("footer_note"),
            )
            return {
                "toast_type": "success",
                "toast_content": "已开启 AI 自动自愈" if target_enabled else "已关闭 AI 自动自愈",
                "card": card,
            }

        if op == "prune":
            days_val = int(action_value.get("days", 7))
            res = self.chatops_router._cmd_prune(
                days_arg=str(days_val), operator=operator, push_reply=False
            )
            card = build_feishu_card(
                res["title"],
                res["reply"],
                color=res.get("color") or "green",
                fields=res.get("fields"),
                footer_note=f"操作人：{operator} ｜ 飞书卡片一键确认",
            )
            return {
                "toast_type": "success" if res["ok"] else "error",
                "toast_content": f"已完成历史清理（保留 {days_val} 天）" if res["ok"] else "清理失败",
                "card": card,
            }

        if not rem_id:
            return {
                "toast_type": "warning",
                "toast_content": "缺少修复提案 ID",
                "card": None,
            }

        proposal = self.db.get_remediation(rem_id)
        if not proposal:
            return {
                "toast_type": "error",
                "toast_content": f"未找到修复提案 {rem_id}",
                "card": None,
            }

        if proposal["status"] != "pending_approval":
            done_card = build_feishu_card(
                f"ℹ️ 提案已处理 · {rem_id}",
                f"当前状态：`{proposal['status']}`（处理人：`{proposal.get('approved_by') or '-'}`），无需重复操作。",
                color="grey",
                fields=[
                    ("提案编号", f"`{rem_id}`"),
                    ("关联事件", f"`{proposal['incident_id']}`"),
                ],
            )
            return {
                "toast_type": "info",
                "toast_content": f"提案已处于 {proposal['status']} 状态",
                "card": done_card,
            }

        if op == "reject":
            res = self.chatops_router._cmd_reject(
                rem_id=rem_id,
                comment="经飞书交互卡片一键点击驳回",
                operator=operator,
                push_reply=False,
            )
            card = build_feishu_card(
                res["title"],
                res["reply"],
                color=res.get("color") or "grey",
                fields=res.get("fields"),
                footer_note=res.get("footer_note"),
            )
            return {
                "toast_type": "success" if res["ok"] else "error",
                "toast_content": "已驳回修复提案并记录审计日志" if res["ok"] else "驳回失败",
                "card": card,
            }

        # op == "approve": 立即返回「执行中」卡片消除按钮防连点，并将真实修复+复检提交后台线程
        act = proposal["action"]
        act_label = ACTION_METADATA.get(act, {}).get("label", act)
        progress_card = build_feishu_card(
            f"⏳ 正在执行安全修复 · {rem_id}",
            f"已收到你的确认，正在按白名单执行「{act_label}」并等待健康复检，完成后将自动更新结果。",
            color="blue",
            fields=[
                ("执行动作", f"`{act}`"),
                ("操作目标", f"`{proposal['target']}`"),
            ],
            footer_note=f"审批人：{operator} ｜ 关联事件：{proposal['incident_id']}",
        )

        if run_async:
            self._executor.submit(
                self._execute_card_approve_async,
                rem_id=rem_id,
                operator=operator,
                open_message_id=open_message_id,
                open_chat_id=open_chat_id,
            )
        else:
            self._execute_card_approve_async(
                rem_id=rem_id,
                operator=operator,
                open_message_id=open_message_id,
                open_chat_id=open_chat_id,
            )

        return {
            "toast_type": "info",
            "toast_content": "⏳ 已确认，正在执行修复并自动复检...",
            "card": progress_card,
        }

    def _execute_card_approve_async(
        self,
        *,
        rem_id: str,
        operator: str,
        open_message_id: str | None,
        open_chat_id: str | None,
    ) -> None:
        try:
            res = self.chatops_router._cmd_approve(
                rem_id=rem_id,
                comment="经飞书交互卡片一键点击确认执行",
                operator=operator,
                push_reply=False,
            )
            final_card = build_feishu_card(
                res["title"],
                res["reply"],
                color=res.get("color") or ("green" if res["ok"] else "orange"),
                fields=res.get("fields"),
                footer_note=res.get("footer_note"),
            )
            # 1) 原地刷新被点击的卡片为最终复检闭环结果
            updated_inplace = False
            if open_message_id and self.notifier.feishu_app is not None:
                updated_inplace = self.notifier.feishu_app.update_card_message(
                    open_message_id, final_card
                )
            # 2) 若原地更新未生效，回退向群内推送结果卡片确保值班人员可见
            if not updated_inplace:
                self.notifier.reply_feishu_card(
                    title=res["title"],
                    markdown_body=res["reply"],
                    ok=bool(res.get("ok", True)),
                    message_id=open_message_id,
                    chat_id=open_chat_id,
                    color=res.get("color"),
                    fields=res.get("fields"),
                    footer_note=res.get("footer_note"),
                )
        except Exception as exc:
            logger.exception("后台执行卡片点击审批 %s 异常: %s", rem_id, exc)

    def _on_p2_message_receive(self, data: Any) -> None:
        """飞书消息事件回调入口：快速解析字段并丢入线程池异步执行，绝不阻塞 WebSocket 心跳。"""
        try:
            header = getattr(data, "header", None)
            event = getattr(data, "event", None)
            msg = getattr(event, "message", None)
            sender = getattr(event, "sender", None)
            sender_id_obj = getattr(sender, "sender_id", None)

            event_id = getattr(header, "event_id", None)
            message_id = getattr(msg, "message_id", None)
            chat_id = getattr(msg, "chat_id", None)
            chat_type = getattr(msg, "chat_type", None)
            message_type = getattr(msg, "message_type", None)
            raw_content = getattr(msg, "content", "") or ""
            sender_open_id = getattr(sender_id_obj, "open_id", None)
            sender_type = getattr(sender, "sender_type", None)

            logger.info(
                "收到飞书长连接消息 event_id=%s chat_id=%s type=%s sender=%s",
                event_id,
                chat_id,
                chat_type,
                sender_open_id,
            )
            self._executor.submit(
                self._safe_process_message,
                event_id=event_id,
                message_id=message_id,
                chat_id=chat_id,
                chat_type=chat_type,
                sender_open_id=sender_open_id,
                sender_type=sender_type,
                message_type=message_type,
                raw_content=raw_content,
            )
        except Exception as exc:
            logger.exception("解析飞书长连接消息异常: %s", exc)

    def _on_p2_card_action(self, data: Any) -> Any:
        """飞书交互卡片按钮点击回调入口（card.action.trigger）。"""
        from lark_oapi.event.callback.model.p2_card_action_trigger import (
            P2CardActionTriggerResponse,
        )

        try:
            header = getattr(data, "header", None)
            event = getattr(data, "event", None)
            action_obj = getattr(event, "action", None)
            operator_obj = getattr(event, "operator", None)
            ctx_obj = getattr(event, "context", None)

            event_id = getattr(header, "event_id", None)
            action_value = getattr(action_obj, "value", None) or {}
            operator_open_id = getattr(operator_obj, "open_id", None)
            open_message_id = getattr(ctx_obj, "open_message_id", None)
            open_chat_id = getattr(ctx_obj, "open_chat_id", None)

            logger.info(
                "收到飞书卡片按钮点击 event_id=%s op=%s rem_id=%s operator=%s",
                event_id,
                action_value.get("op"),
                action_value.get("rem_id"),
                operator_open_id,
            )
            result = self.process_card_action(
                event_id=event_id,
                action_value=action_value,
                operator_open_id=operator_open_id,
                open_message_id=open_message_id,
                open_chat_id=open_chat_id,
                run_async=True,
            )
            payload: dict[str, Any] = {
                "toast": {
                    "type": result["toast_type"],
                    "content": result["toast_content"],
                }
            }
            if result.get("card"):
                payload["card"] = {"type": "raw", "data": result["card"]}
            return P2CardActionTriggerResponse(payload)
        except Exception as exc:
            logger.exception("处理飞书卡片交互回调异常: %s", exc)
            return P2CardActionTriggerResponse(
                {"toast": {"type": "error", "content": f"处理异常：{exc}"}}
            )

    def _safe_process_message(self, **kwargs: Any) -> None:
        try:
            self.process_feishu_event(**kwargs)
        except Exception as exc:
            logger.exception("异步执行飞书长连接指令异常: %s", exc)

    def _run_loop(self) -> None:
        try:
            import lark_oapi as lark
            import lark_oapi.ws.client as lark_ws_client
        except ImportError as exc:
            self.last_error = f"缺少 lark-oapi 依赖: {exc}"
            logger.error("无法启动飞书长连接：%s", self.last_error)
            return

        thread_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(thread_loop)
        if hasattr(lark_ws_client, "loop"):
            lark_ws_client.loop = thread_loop

        event_handler = (
            lark.EventDispatcherHandler.builder("", "")
            .register_p2_im_message_receive_v1(self._on_p2_message_receive)
            .register_p2_card_action_trigger(self._on_p2_card_action)
            .build()
        )

        while not self._stop_event.is_set():
            try:
                ws_client = lark.ws.Client(
                    self.cfg.feishu_app_id,
                    self.cfg.feishu_app_secret,
                    event_handler=event_handler,
                    log_level=lark.LogLevel.INFO,
                    auto_reconnect=True,
                )
                self.started = True
                self.last_error = None
                logger.info(
                    "正在建立飞书企业自建应用 WebSocket 长连接（app_id=%s，含消息与卡片交互回调）...",
                    self.cfg.feishu_app_id,
                )
                ws_client.start()
            except Exception as exc:
                self.started = False
                self.last_error = str(exc)
                logger.warning("飞书长连接异常断开，10 秒后自动重连: %s", exc)
            if self._stop_event.wait(10.0):
                break

        try:
            thread_loop.close()
        except Exception:
            pass

    def start(self) -> None:
        if not self.cfg.feishu_app_enabled:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="opspilot-feishu-ws", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self.started = False
        self._executor.shutdown(wait=False)
