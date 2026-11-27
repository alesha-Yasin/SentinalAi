from datetime import timezone

import pytest

from agents.threat_detection.detector import InvalidFlow
from agents.threat_detection.store import alert_row, flow_row, parse_time

FLOW = {
    "flow_id": "sensor-01-1730000000000-17",
    "sensor_id": "sensor-01",
    "src_ip": "192.168.56.10",
    "src_port": 51322,
    "dst_ip": "192.168.56.20",
    "dst_port": 80,
    "protocol": "tcp",
    "start_time": "2026-10-27T10:15:02Z",
    "duration_ms": 842,
    "packets_in": 9,
    "packets_out": 12,
    "bytes_in": 1204,
    "bytes_out": 5310,
    "features": {"Flow Duration": 842000, "Flow Byts/s": float("inf"), "Label": "Benign"},
    "snort_alerts": [],
}


def test_flow_row_maps_the_flow_record_to_columns():
    row = flow_row(FLOW)
    assert row["flow_uid"] == "sensor-01-1730000000000-17"
    assert (row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"]) == (
        "192.168.56.10",
        51322,
        "192.168.56.20",
        80,
    )
    assert (row["duration_ms"], row["bytes_in"], row["bytes_out"]) == (842, 1204, 5310)
    assert row["captured_at"].isoformat() == "2026-10-27T10:15:02+00:00"
    assert row["features"] == {"Flow Duration": 842000.0}  # only finite numbers are stored


@pytest.mark.parametrize("field", ["src_ip", "dst_ip"])
@pytest.mark.parametrize("value", ["not-an-ip", "", None, "999.1.1.1"])
def test_flow_row_rejects_unusable_addresses(field, value):
    with pytest.raises(InvalidFlow):
        flow_row({**FLOW, field: value})


def test_flow_row_accepts_ipv6_and_missing_counters():
    row = flow_row({"src_ip": "fe80::1", "dst_ip": " 10.0.0.5 ", "features": {}})
    assert (row["src_ip"], row["dst_ip"]) == ("fe80::1", "10.0.0.5")
    assert row["flow_uid"] is None and row["src_port"] is None and row["duration_ms"] is None
    assert row["dst_port"] == 0 and row["protocol"] == ""
    assert row["captured_at"].tzinfo is not None  # no start_time: now


def test_alert_row_maps_the_alert_message_to_columns():
    alert = {
        "alert_id": "8d0b9f1e-5c1a-4d2b-9b7e-2f6a1c3d4e5f",
        "timestamp": "2026-10-27T10:15:03.250Z",
        "source": "snort",
        "attack_type": "web_attack",
        "model_confidence": 1.0,
        "top_features": [],
        "snort": {"sid": 1000001, "msg": "SQL injection attempt", "priority": 1},
        "status": "NEW",
    }
    row = alert_row(alert, flow_pk=7)
    assert row["alert_uuid"] == alert["alert_id"]
    assert row["flow_id"] == 7
    assert row["model_version"] is None
    assert row["snort"]["sid"] == 1000001
    assert row["created_at"].isoformat() == "2026-10-27T10:15:03.250000+00:00"


def test_parse_time():
    assert parse_time("2026-10-27T10:15:02").tzinfo == timezone.utc  # no offset: UTC
    assert parse_time("2026-10-27T12:15:02+02:00").utcoffset().total_seconds() == 7200
    assert parse_time("yesterday").tzinfo is not None
    assert parse_time(None).tzinfo is not None
