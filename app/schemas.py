from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(pattern=r"^(analyst_n1|analyst_n2|admin)$")


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    role: str


class TransitionRequest(BaseModel):
    target: str
    comment: str = Field(default="", max_length=2000)


class CommentRequest(BaseModel):
    comment: str = Field(min_length=1, max_length=2000)


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    actor: str
    action: str
    from_status: str | None
    to_status: str | None
    comment: str
    created_at: datetime


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    wazuh_id: str | None
    rule_id: str
    level: int
    timestamp: datetime


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    status: str
    severity: str
    risk_score: float
    scoring_method: str
    mitre_technique_ids: list
    mitre_tactics: list
    rule_id: str
    agent_name: str | None
    src_ip: str | None
    cti_hit: bool
    alert_count: int
    assigned_to: str | None
    first_seen: datetime
    last_seen: datetime
    created_at: datetime


class IncidentDetail(IncidentOut):
    rule_description: str
    score_features: dict
    allowed_transitions: list[str] = []
    alerts: list[AlertOut]
    events: list[EventOut]


class IngestResult(BaseModel):
    received: int
    incidents_created: int
    incidents_updated: int
    escalated: list[int]
