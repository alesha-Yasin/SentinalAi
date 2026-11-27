"""SQLAlchemy models - the 15 tables described in docs/database.md."""

from datetime import datetime

from sqlalchemy import JSON, Boolean, Date, DateTime, ForeignKey, Integer, Numeric, String, Text, func
from sqlalchemy.dialects.postgresql import BIGINT, CIDR, INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base

Json = JSONB().with_variant(JSON(), "sqlite")
# SQLite (unit tests) has no INET / CIDR types and only auto-increments INTEGER primary keys
BigInt = BIGINT().with_variant(Integer(), "sqlite")
Inet = INET().with_variant(String(45), "sqlite")
Cidr = CIDR().with_variant(String(49), "sqlite")


class User(Base):
    __tablename__ = "users"
    user_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(10))  # ADMIN | ANALYST | VIEWER
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Flow(Base):
    __tablename__ = "flows"
    flow_id: Mapped[int] = mapped_column(BigInt, primary_key=True)
    flow_uid: Mapped[str | None] = mapped_column(String(80), index=True)  # FlowRecord.flow_id
    sensor_id: Mapped[str | None] = mapped_column(String(50))
    src_ip: Mapped[str] = mapped_column(Inet)
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_ip: Mapped[str] = mapped_column(Inet)
    dst_port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10))
    duration_ms: Mapped[int | None] = mapped_column(BigInt)
    packets_in: Mapped[int | None] = mapped_column(BigInt)
    packets_out: Mapped[int | None] = mapped_column(BigInt)
    bytes_in: Mapped[int | None] = mapped_column(BigInt)
    bytes_out: Mapped[int | None] = mapped_column(BigInt)
    features: Mapped[dict] = mapped_column(Json)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Alert(Base):
    __tablename__ = "alerts"
    alert_id: Mapped[int] = mapped_column(BigInt, primary_key=True)
    alert_uuid: Mapped[str | None] = mapped_column(String(36), unique=True)  # Alert.alert_id of the message
    flow_id: Mapped[int | None] = mapped_column(ForeignKey("flows.flow_id"))
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.incident_id"))
    profile_id: Mapped[int | None] = mapped_column(ForeignKey("ai_agent_profiles.profile_id"))
    source: Mapped[str] = mapped_column(String(20))  # snort | xgboost | isolation_forest | ai_agent_monitor
    attack_type: Mapped[str] = mapped_column(String(50))
    model_confidence: Mapped[float] = mapped_column(Numeric(5, 4))
    model_version: Mapped[str | None] = mapped_column(String(20))
    top_features: Mapped[list | None] = mapped_column(Json)  # [{name, value, contribution}]
    snort: Mapped[dict | None] = mapped_column(Json)  # {sid, msg, priority} when source is snort
    status: Mapped[str] = mapped_column(String(15), default="NEW")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Incident(Base):
    __tablename__ = "incidents"
    incident_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(120))
    src_ip: Mapped[str] = mapped_column(Inet)
    target_ip: Mapped[str] = mapped_column(Inet)
    confidence: Mapped[float] = mapped_column(Numeric(5, 4))
    severity: Mapped[str] = mapped_column(String(10))  # LOW | MEDIUM | HIGH | CRITICAL
    status: Mapped[str] = mapped_column(String(20), default="NEW")
    mitre_technique: Mapped[str | None] = mapped_column(String(20))
    assignee_id: Mapped[int | None] = mapped_column(ForeignKey("users.user_id"))
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class IncidentNote(Base):
    __tablename__ = "incident_notes"
    note_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.incident_id"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.user_id"))
    note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Explanation(Base):
    __tablename__ = "explanations"
    explanation_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.incident_id"))
    feature_attribution: Mapped[dict] = mapped_column(Json)
    plain_text: Mapped[str] = mapped_column(Text)
    evidence_trail: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ResponseAction(Base):
    __tablename__ = "response_actions"
    action_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.incident_id"))
    action_type: Mapped[str] = mapped_column(String(12))  # BLOCK | THROTTLE | ALERT_ONLY
    target_ip: Mapped[str] = mapped_column(Inet)
    status: Mapped[str] = mapped_column(String(12), default="PENDING")
    approved_by: Mapped[int | None] = mapped_column(ForeignKey("users.user_id"))
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class WhitelistEntry(Base):
    __tablename__ = "whitelist"
    whitelist_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_or_cidr: Mapped[str] = mapped_column(Cidr)
    description: Mapped[str] = mapped_column(String(120))
    added_by: Mapped[int | None] = mapped_column(ForeignKey("users.user_id"))


class ModelVersion(Base):
    __tablename__ = "model_versions"
    model_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    model_type: Mapped[str] = mapped_column(String(30))  # xgboost | isolation_forest
    version: Mapped[str] = mapped_column(String(20))
    file_path: Mapped[str] = mapped_column(String(255))
    metrics: Mapped[dict | None] = mapped_column(Json)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class TrainingSample(Base):
    __tablename__ = "training_samples"
    sample_id: Mapped[int] = mapped_column(BigInt, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.alert_id"))
    label: Mapped[str] = mapped_column(String(50))
    labelled_by: Mapped[int] = mapped_column(ForeignKey("users.user_id"))
    used_in_model: Mapped[int | None] = mapped_column(ForeignKey("model_versions.model_id"))
    labelled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AIAgentProfile(Base):
    __tablename__ = "ai_agent_profiles"
    profile_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    agent_name: Mapped[str] = mapped_column(String(60))
    host_ip: Mapped[str] = mapped_column(Inet)
    known_destinations: Mapped[dict | None] = mapped_column(Json)
    avg_upload_bytes: Mapped[float | None] = mapped_column(Numeric)
    active_hours: Mapped[str | None] = mapped_column(String(30))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ThreatIntel(Base):
    __tablename__ = "threat_intel"
    indicator: Mapped[str] = mapped_column(String(255), primary_key=True)
    indicator_type: Mapped[str] = mapped_column(String(10))  # ip | domain
    reputation_score: Mapped[int] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(60))
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Notification(Base):
    __tablename__ = "notifications"
    notification_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.incident_id"))
    channel: Mapped[str] = mapped_column(String(10))  # email | telegram
    recipient: Mapped[str] = mapped_column(String(120))
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AuditLog(Base):
    __tablename__ = "audit_logs"
    log_id: Mapped[int] = mapped_column(BigInt, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.user_id"))
    action: Mapped[str] = mapped_column(String(80))
    details: Mapped[dict | None] = mapped_column(Json)
    logged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Report(Base):
    __tablename__ = "reports"
    report_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    period_start: Mapped[datetime] = mapped_column(Date)
    period_end: Mapped[datetime] = mapped_column(Date)
    format: Mapped[str] = mapped_column(String(5))  # pdf | csv
    file_path: Mapped[str] = mapped_column(String(255))
    generated_by: Mapped[int] = mapped_column(ForeignKey("users.user_id"))
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
