from datetime import datetime, timezone

from app.schemas.messages import Alert


def test_alert_example_validates():
    a = Alert(
        alert_id="x",
        timestamp=datetime.now(timezone.utc),
        sensor_id="sensor-01",
        source="xgboost",
        flow={"src_ip": "10.0.0.1"},
        attack_type="web_attack",
        model_confidence=0.93,
    )
    assert a.schema_version == "1.0"
    assert a.status == "NEW"
