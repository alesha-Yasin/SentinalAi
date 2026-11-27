"""Persistence of flagged flows and their alerts (tables `flows` and `alerts`, docs/database.md).

The tables are defined by the backend (backend/app/db/models.py); the agent reads their layout
from the database instead of keeping a second definition.
"""

import ipaddress
import logging
from datetime import datetime, timezone

from sqlalchemy import MetaData, Table, insert

from agents.threat_detection.detector import InvalidFlow
from agents.threat_detection.features import numeric_features

log = logging.getLogger("threat_detection")


def parse_time(value) -> datetime:
    """ISO-8601 string -> aware datetime; now (UTC) when the value cannot be parsed."""
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _address(flow: dict, field: str) -> str:
    try:
        return str(ipaddress.ip_address(str(flow.get(field)).strip()))
    except ValueError:
        raise InvalidFlow(f"{field} is not an IP address: {flow.get(field)!r}") from None


def flow_row(flow: dict) -> dict:
    """Column values of `flows` for a FlowRecord. Raises InvalidFlow on an unusable address."""
    return {
        "flow_uid": str(flow.get("flow_id", ""))[:80] or None,
        "sensor_id": str(flow.get("sensor_id", ""))[:50] or None,
        "src_ip": _address(flow, "src_ip"),
        "src_port": _int(flow.get("src_port")),
        "dst_ip": _address(flow, "dst_ip"),
        "dst_port": _int(flow.get("dst_port")) or 0,
        "protocol": str(flow.get("protocol", ""))[:10],
        "duration_ms": _int(flow.get("duration_ms")),
        "packets_in": _int(flow.get("packets_in")),
        "packets_out": _int(flow.get("packets_out")),
        "bytes_in": _int(flow.get("bytes_in")),
        "bytes_out": _int(flow.get("bytes_out")),
        "features": numeric_features(flow.get("features")),
        "captured_at": parse_time(flow.get("start_time")),
    }


def alert_row(alert: dict, flow_pk: int) -> dict:
    """Column values of `alerts` for an Alert message."""
    return {
        "alert_uuid": alert["alert_id"],
        "flow_id": flow_pk,
        "source": alert["source"],
        "attack_type": alert["attack_type"],
        "model_confidence": alert["model_confidence"],
        "model_version": alert.get("model_version"),
        "top_features": alert.get("top_features") or [],
        "snort": alert.get("snort"),
        "status": alert.get("status", "NEW"),
        "created_at": parse_time(alert.get("timestamp")),
    }


class AlertStore:
    def __init__(self, engine):
        self.engine = engine
        self._flows: Table | None = None
        self._alerts: Table | None = None

    def _tables(self) -> tuple[Table, Table]:
        if self._flows is None or self._alerts is None:
            meta = MetaData()
            self._flows = Table("flows", meta, autoload_with=self.engine, resolve_fks=False)
            self._alerts = Table("alerts", meta, autoload_with=self.engine, resolve_fks=False)
        return self._flows, self._alerts

    def check(self) -> None:
        """Load the table layout; raises when the tables do not exist or the database is down."""
        self._tables()

    def save(self, flow_values: dict, alerts: list[dict]) -> list[int]:
        """Store the flow (`flow_row` values) once and one row per alert in one transaction.

        Returns the ids of the new alert rows.
        """
        flows, alerts_table = self._tables()
        with self.engine.begin() as conn:
            flow_pk = conn.execute(
                insert(flows).values(_existing(flows, flow_values)).returning(flows.c.flow_id)
            ).scalar_one()
            return [
                conn.execute(
                    insert(alerts_table)
                    .values(_existing(alerts_table, alert_row(alert, flow_pk)))
                    .returning(alerts_table.c.alert_id)
                ).scalar_one()
                for alert in alerts
            ]


def _existing(table: Table, values: dict) -> dict:
    """Only the values whose column the table has (a database created before a column was added)."""
    return {name: value for name, value in values.items() if name in table.c}
