from typing import Any

from pydantic import BaseModel, Field


class AlertItem(BaseModel):
    status: str = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: str | None = None
    endsAt: str | None = None
    generatorURL: str | None = None
    fingerprint: str | None = None


class AlertmanagerWebhookPayload(BaseModel):
    version: str | None = "4"
    groupKey: str | None = None
    receiver: str | None = "opspilot-webhook"
    status: str = "firing"
    alerts: list[AlertItem] = Field(default_factory=list)
    commonLabels: dict[str, str] = Field(default_factory=dict)
    commonAnnotations: dict[str, str] = Field(default_factory=dict)


class ToolCallTrace(BaseModel):
    step: int
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    summary: str
    raw_preview: str = ""
    duration_ms: int = 0


class DiagnosisReport(BaseModel):
    summary: str
    root_cause: str
    impact: str
    confidence: float = Field(ge=0.0, le=1.0, default=0.85)
    evidence: list[str] = Field(default_factory=list)
    matched_sops: list[str] = Field(default_factory=list)
    recommended_action: str = "manual_escalation"
    recommended_target: str = ""
    risk_level: str = "L2"
    action_reason: str = ""
    manual_steps: list[str] = Field(default_factory=list)
    tool_traces: list[ToolCallTrace] = Field(default_factory=list)
    engine_mode: str = "mock"
    model_name: str = "opspilot-mock-v1"
    diagnosis_duration_ms: int = 0


class ApprovalRequest(BaseModel):
    operator: str = "sre-oncall"
    comment: str = ""
    expected_action: str | None = None


class PolicyUpdateRequest(BaseModel):
    auto_remediate_l1: bool | None = None
    l1_auto_actions: list[str] | None = None
    operator: str = "sre-oncall"


class ChatOpsCommandRequest(BaseModel):
    text: str
    operator: str = "chatops-sre"
    push_reply: bool = False
