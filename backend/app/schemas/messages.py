"""Pydantic models for the messages defined in docs/alert_format.md (schema_version 1.0)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

AttackType = Literal[
    "benign",
    "dos",
    "ddos",
    "brute_force",
    "botnet",
    "port_scan",
    "web_attack",
    "infiltration",
    "anomaly",
    "agent_hijack",
]
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ActionType = Literal["BLOCK", "THROTTLE", "ALERT_ONLY"]


class SnortAlert(BaseModel):
    sid: int
    gid: int = 1
    msg: str
    priority: int
    classification: str | None = None


class FlowRecord(BaseModel):
    flow_id: str
    sensor_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    start_time: datetime
    duration_ms: int
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    features: dict[str, float] = Field(default_factory=dict)
    snort_alerts: list[SnortAlert] = Field(default_factory=list)


class FeatureContribution(BaseModel):
    name: str
    value: float
    contribution: float


class Alert(BaseModel):
    alert_id: str
    schema_version: str = "1.0"
    timestamp: datetime
    sensor_id: str
    source: Literal["snort", "xgboost", "isolation_forest", "ai_agent_monitor"]
    flow: dict
    attack_type: AttackType
    model_confidence: float = Field(ge=0, le=1)
    model_version: str | None = None
    top_features: list[FeatureContribution] = Field(default_factory=list)
    snort: dict | None = None
    agent_profile_id: int | None = None
    status: Literal["NEW", "CORRELATED", "CONFIRMED", "DISMISSED"] = "NEW"


class Incident(BaseModel):
    incident_id: int | None = None
    title: str
    created_at: datetime
    src_ip: str
    target_ip: str
    alert_ids: list[str]
    confidence: float = Field(ge=0, le=1)
    severity: Severity
    status: str = "NEW"
    mitre: dict | None = None
    threat_intel: dict | None = None
    explanation: dict | None = None
    actions: list[int] = Field(default_factory=list)


class ResponseActionMsg(BaseModel):
    action_id: int | None = None
    incident_id: int
    action_type: ActionType
    target_ip: str
    decided_by: str = "auto"
    confidence_at_decision: float
    status: str = "PENDING"
    executed_at: datetime | None = None
    expires_at: datetime | None = None
    reverted_at: datetime | None = None
    dry_run: bool = True


class Feedback(BaseModel):
    alert_id: str
    verdict: Literal["confirm", "dismiss"]
    label: AttackType
    analyst_id: int
    timestamp: datetime
