from typing import Any, Literal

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
    confidence: float = Field(ge=0.0, le=1.0, default=0.8)
    evidence: list[str] = Field(default_factory=list)
    matched_sops: list[str] = Field(default_factory=list)
    recommended_action: Literal["restart_container", "cleanup_docker_disk", "manual_escalation"] = (
        "manual_escalation"
    )
    recommended_target: str = ""
    risk_level: str = "HIGH"
    failure_class: str = "unknown"
    action_reason: str = ""
    manual_steps: list[str] = Field(default_factory=list)
    tool_traces: list[ToolCallTrace] = Field(default_factory=list)
    model_name: str = ""
    diagnosis_duration_ms: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0


class SilenceCreateRequest(BaseModel):
    service: str = Field(default="*", description="服务/容器名，* 表示全局静默")
    duration_minutes: int | None = Field(default=15, ge=1, le=10080)
    starts_at: float | None = None
    ends_at: float | None = None
    reason: str = Field(default="发布维护窗口", max_length=300)
    operator: str = Field(default="sre-oncall", max_length=64)


class ResolveIncidentRequest(BaseModel):
    operator: str = Field(default="sre-oncall", max_length=64)
    comment: str = Field(default="人工确认业务已恢复", max_length=300)


class PolicyUpdateRequest(BaseModel):
    auto_remediate_enabled: bool | None = None
    operator: str = Field(default="sre-oncall", max_length=64)
