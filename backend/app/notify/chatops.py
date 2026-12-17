import logging
from typing import Any

import httpx

from app.config import Settings
from app.models import DiagnosisReport

logger = logging.getLogger("opspilot.notify")


class ChatOpsNotifier:
    """可选外部值班群通知器：支持飞书、钉钉、企业微信 Webhook，未配置时静默跳过。"""

    def __init__(self, cfg: Settings):
        self.cfg = cfg

    def send_incident_report(
        self, incident: dict[str, Any], report: DiagnosisReport, proposal: dict[str, Any] | None
    ) -> bool:
        provider = self.cfg.chatops_provider
        url = self.cfg.chatops_webhook_url
        if provider == "none" or not url:
            return False

        action_txt = (
            f"{proposal['action']} ({proposal['risk_level']}, 状态: {proposal['status']})"
            if proposal
            else "待人工评估"
        )
        markdown_text = (
            f"【OpsPilot 智能排障报告】{incident['id']}\n"
            f"- 服务：{incident['service']} | 级别：{incident['severity'].upper()}\n"
            f"- 告警收敛：已收敛 {incident['raw_alert_count']} 条原始告警（{', '.join(incident['alert_names'])}）\n"
            f"- 故障摘要：{report.summary}\n"
            f"- 根因分析：{report.root_cause}\n"
            f"- 推荐处置：{action_txt}\n"
            f"- 推理模式：{report.engine_mode} ({report.model_name}) | 耗时：{report.diagnosis_duration_ms}ms"
        )

        payload: dict[str, Any]
        if provider == "feishu":
            payload = {
                "msg_type": "text",
                "content": {"text": markdown_text},
            }
        elif provider == "dingtalk":
            payload = {
                "msgtype": "markdown",
                "markdown": {
                    "title": f"OpsPilot 告警诊断 {incident['id']}",
                    "text": markdown_text,
                },
            }
        elif provider == "wecom":
            payload = {
                "msgtype": "markdown",
                "markdown": {"content": markdown_text},
            }
        else:
            return False

        try:
            with httpx.Client(timeout=6.0) as client:
                resp = client.post(url, json=payload)
                resp.raise_for_status()
            logger.info("已通过 %s 推送事件 %s 诊断报告", provider, incident["id"])
            return True
        except Exception as exc:
            logger.warning("ChatOps (%s) 推送失败，不影响主流程: %s", provider, exc)
            return False
