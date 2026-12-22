"""Pydantic v2 request and response schemas for TraceProof API v1."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class CreateRunRequest(BaseModel):
    scenario: str = Field(default="clean_baseline", min_length=1, max_length=64)
    seed: int = Field(default=42)
    include_background: bool | None = None
    step_mode: bool | None = None
    auto_pause_at_review: bool = False


class InjectThreatRequest(BaseModel):
    threat_id: str = Field(min_length=1, max_length=64)
    session_ref: str = Field(default="S501", min_length=1, max_length=32)


class ControlRunRequest(BaseModel):
    action: Literal[
        "play",
        "pause",
        "step",
        "run_all",
        "speed",
        "auto_pause",
        "step_mode",
        "followup",
        "health_check",
        "advance_clean_interval",
        "renewed_alert",
        "retrieve_archive",
        "archive",
    ]
    speed: float | None = None
    session_ref: str | None = None
    incident_id: str | None = None
    enabled: bool | None = None


class IngestPacketRequest(BaseModel):
    run_id: str
    channel: str
    key_hint: str | None = None
    raw_b64: str
    signature_b64: str


class ProposalActionItem(BaseModel):
    action_id: str
    target: str


class CreateProposalRequest(BaseModel):
    kind: Literal["containment", "recovery", "dismissal"] = "containment"
    actions: list[ProposalActionItem] = Field(default_factory=list)
    justification: str = Field(min_length=5, max_length=1000)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject", "request_evidence"]
    reason: str = Field(min_length=3, max_length=1000)
    password: str = Field(min_length=1, max_length=256)
    expected_digest: str | None = None


class CancelApprovalRequest(BaseModel):
    reason: str = Field(default="Cancelled by operator", max_length=500)


class IncidentNoteRequest(BaseModel):
    body: str = Field(min_length=2, max_length=2000)


class ResolveIncidentRequest(BaseModel):
    resolution_notes: str = Field(min_length=5, max_length=2000)
