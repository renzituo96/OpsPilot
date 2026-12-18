import asyncio
import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from app.config import Settings
from app.db.database import Database
from app.notify.chatops import ChatOpsCommandRouter, ChatOpsNotifier

logger = logging.getLogger("opspilot.feishu_ws")


class FeishuLongConnectionRunner:
    """
    飞书企业自建应用 WebSocket 长连接客户端：
    - 无需公网 IP / 域名 / HTTPS / 开放 8000 端口，主动与飞书建立双向长连接
    - 接收 im.message.receive_v1 事件（群内 @机器人 与 单聊私信均支持）
    - 自动持久化绑定当前会话 chat_id，单机器人统一负责「收群指令 + 主动推故障卡片」
    - 使用独立守护线程 + 隔离 asyncio 事件循环 + 工作线程池，避免与 FastAPI / Uvicorn 冲突或阻塞心跳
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
        # 1) 忽略机器人自身发出的消息，防止任何循环触发
        if sender_type and sender_type.lower() == "app":
            return None

        # 2) 幂等去重：防止长连接重连或重试重复执行修复命令
        if self.chatops_router.is_duplicate_event(event_id):
            logger.debug("忽略重复飞书事件 event_id=%s", event_id)
            return {"status": "duplicate_ignored", "event_id": event_id}

        # 3) 仅处理文本消息，避免群里图片/文件/表情误触发回复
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

        # 4) 自动绑定默认推送群（无显式 FEISHU_CHAT_ID 时，群聊优先于私聊并持久化到 SQLite）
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

        reply_body = res["reply"]
        if newly_bound and res.get("chat_id") != chat_id:
            reply_body = (
                f"{reply_body}\n\n"
                f"> 📌 已自动绑定当前会话（`{chat_id}`）为默认告警推送目标；如需切换群聊，在新群发 `绑定本群` 即可。"
            )

        self.notifier.reply_feishu_card(
            title=res["title"],
            markdown_body=reply_body,
            ok=bool(res.get("ok", True)),
            message_id=message_id,
            chat_id=chat_id,
        )
        return res

    def _on_p2_message_receive(self, data: Any) -> None:
        """飞书 SDK 回调入口：快速解析字段并丢入线程池异步执行，绝不阻塞 WebSocket 心跳。"""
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
                self._safe_process,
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

    def _safe_process(self, **kwargs: Any) -> None:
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

        # 独立事件循环，规避与 Uvicorn 主线程事件循环冲突
        thread_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(thread_loop)
        # lark-oapi 内部在模块级缓存了 loop，需显式切换到本守护线程的事件循环
        if hasattr(lark_ws_client, "loop"):
            lark_ws_client.loop = thread_loop

        event_handler = (
            lark.EventDispatcherHandler.builder("", "")
            .register_p2_im_message_receive_v1(self._on_p2_message_receive)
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
                logger.info("正在建立飞书企业自建应用 WebSocket 长连接（app_id=%s）...", self.cfg.feishu_app_id)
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
