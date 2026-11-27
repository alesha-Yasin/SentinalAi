"""Response models of the alerts endpoints: a stored Alert in the docs/alert_format.md shape."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.messages import FeatureContribution

AlertSource = Literal["snort", "xgboost", "isolation_forest", "ai_agent_monitor"]
AlertStatus = Literal["NEW", "CORRELATED", "CONFIRMED", "DISMISSED"]


class AlertOut(BaseModel):
    id: int  # database key, used in /alerts/{id}
    alert_id: str | None = None  # uuid of the Alert message
    schema_version: str = "1.0"
    timestamp: datetime
    sensor_id: str | None = None
    source: str
    flow: dict | None = None
    attack_type: str
    model_confidence: float
    model_version: str | None = None
    top_features: list[FeatureContribution] = Field(default_factory=list)
    snort: dict | None = None
    agent_profile_id: int | None = None
    status: str


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int
    page: int
    page_size: int
