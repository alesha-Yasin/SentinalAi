"""Alerts endpoints - see docs/api.md."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import current_user
from app.db.models import Alert, Flow
from app.db.session import get_db
from app.schemas.alerts import AlertOut, AlertPage, AlertSource, AlertStatus
from app.schemas.messages import AttackType

router = APIRouter(prefix="/alerts", tags=["Alerts"])

MAX_PAGE_SIZE = 200
BIGINT_DIGITS = 18


def _utc(value: datetime | None) -> datetime | None:
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=timezone.utc)  # SQLite returns naive datetimes


def _flow(flow: Flow) -> dict:
    fields = {
        "flow_id": flow.flow_uid,
        "src_ip": str(flow.src_ip),
        "src_port": flow.src_port,
        "dst_ip": str(flow.dst_ip),
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "start_time": _utc(flow.captured_at),
        "duration_ms": flow.duration_ms,
        "packets_in": flow.packets_in,
        "packets_out": flow.packets_out,
        "bytes_in": flow.bytes_in,
        "bytes_out": flow.bytes_out,
    }
    return {name: value for name, value in fields.items() if value is not None}


def to_alert_out(alert: Alert, flow: Flow | None) -> AlertOut:
    """A row of `alerts` (with its flow) in the Alert shape of docs/alert_format.md."""
    return AlertOut(
        id=alert.alert_id,
        alert_id=alert.alert_uuid,
        timestamp=_utc(alert.created_at),
        sensor_id=flow.sensor_id if flow else None,
        source=alert.source,
        flow=_flow(flow) if flow else None,
        attack_type=alert.attack_type,
        model_confidence=float(alert.model_confidence),
        model_version=alert.model_version,
        top_features=alert.top_features or [],
        snort=alert.snort,
        agent_profile_id=alert.profile_id,
        status=alert.status,
    )


@router.get("", response_model=AlertPage, response_model_exclude_none=True)
def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=MAX_PAGE_SIZE),
    attack_type: AttackType | None = None,
    source: AlertSource | None = None,
    alert_status: AlertStatus | None = Query(None, alias="status"),
    db: Session = Depends(get_db),
    user: dict = Depends(current_user),
):
    """Alerts, newest first, optionally filtered by attack_type, source and status."""
    conditions = []
    if attack_type:
        conditions.append(Alert.attack_type == attack_type)
    if source:
        conditions.append(Alert.source == source)
    if alert_status:
        conditions.append(Alert.status == alert_status)
    total = db.scalar(select(func.count()).select_from(Alert).where(*conditions))
    rows = db.execute(
        select(Alert, Flow)
        .outerjoin(Flow, Alert.flow_id == Flow.flow_id)
        .where(*conditions)
        .order_by(Alert.created_at.desc(), Alert.alert_id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return AlertPage(
        items=[to_alert_out(alert, flow) for alert, flow in rows],
        total=total or 0,
        page=page,
        page_size=page_size,
    )


@router.get("/{alert_id}", response_model=AlertOut, response_model_exclude_none=True)
def get_alert(alert_id: str, db: Session = Depends(get_db), user: dict = Depends(current_user)):
    """One stored alert with its top_features. `alert_id` is the database id or the alert uuid."""
    if alert_id.isdigit() and len(alert_id) <= BIGINT_DIGITS:
        condition = Alert.alert_id == int(alert_id)
    else:
        condition = Alert.alert_uuid == alert_id
    row = db.execute(
        select(Alert, Flow).outerjoin(Flow, Alert.flow_id == Flow.flow_id).where(condition)
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "alert not found")
    return to_alert_out(*row)
