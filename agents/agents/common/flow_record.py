"""Build FlowRecord messages (docs/alert_format.md, section 1) from CICFlowMeter CSV rows."""

import math
from datetime import datetime, timezone

# columns of a CICFlowMeter row that are not features
NON_FEATURE_COLUMNS = frozenset({"Flow ID", "Src IP", "Src Port", "Dst IP", "Timestamp", "Label"})
PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}


def _number(value) -> float | None:
    """The cell as a finite float, or None ('Infinity', NaN, text, empty)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _int(value, default: int = 0) -> int:
    number = _number(value)
    return int(number) if number is not None else default


def _text(value, default: str) -> str:
    text = "" if value is None else str(value).strip()
    return text if text and text.lower() != "nan" else default


def flow_record_from_cic_row(
    row: dict,
    *,
    sensor_id: str,
    sequence: int,
    default_src_ip: str = "0.0.0.0",
    default_dst_ip: str = "0.0.0.0",
    now: datetime | None = None,
) -> dict:
    """FlowRecord for one CICFlowMeter row.

    Feature names are kept exactly as in the CSV. Cells that are not finite numbers are left
    out of `features`. The CSE-CIC-IDS2018 CSVs mostly carry no addresses; the defaults are
    used then.
    """
    now = now or datetime.now(timezone.utc)
    features = {}
    for name, value in row.items():
        name = str(name).strip()
        if name in NON_FEATURE_COLUMNS:
            continue
        number = _number(value)
        if number is not None:
            features[name] = int(number) if number.is_integer() else number
    protocol_number = _int(features.get("Protocol"), -1)
    return {
        "flow_id": f"{sensor_id}-{int(now.timestamp() * 1000)}-{sequence}",
        "sensor_id": sensor_id,
        "src_ip": _text(row.get("Src IP"), default_src_ip),
        "src_port": _int(row.get("Src Port")),
        "dst_ip": _text(row.get("Dst IP"), default_dst_ip),
        "dst_port": _int(features.get("Dst Port")),
        "protocol": PROTOCOLS.get(
            protocol_number, str(protocol_number) if protocol_number >= 0 else "unknown"
        ),
        "start_time": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "duration_ms": max(_int(features.get("Flow Duration")), 0) // 1000,  # CICFlowMeter: microseconds
        "packets_in": _int(features.get("Tot Bwd Pkts")),
        "packets_out": _int(features.get("Tot Fwd Pkts")),
        "bytes_in": _int(features.get("TotLen Bwd Pkts")),
        "bytes_out": _int(features.get("TotLen Fwd Pkts")),
        "features": features,
        "snort_alerts": [],
    }
