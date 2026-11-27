from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.security import create_token
from app.db.models import Alert, Flow
from app.db.session import Base, get_db
from app.main import app

T0 = datetime(2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc)
TOP_FEATURES = [
    {"name": "Fwd Pkt Len Max", "value": 1460.0, "contribution": 0.31},
    {"name": "Flow Byts/s", "value": 7730.4, "contribution": 0.22},
    {"name": "Tot Fwd Pkts", "value": 12.0, "contribution": 0.11},
    {"name": "Fwd PSH Flags", "value": 1.0, "contribution": 0.09},
    {"name": "Init Fwd Win Byts", "value": 65535.0, "contribution": 0.05},
]


@pytest.fixture()
def session_factory():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False)
    engine.dispose()


@pytest.fixture()
def client(session_factory):
    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    headers = {"Authorization": f"Bearer {create_token(1, 'VIEWER')}"}
    yield TestClient(app, headers=headers)
    app.dependency_overrides.clear()


@pytest.fixture()
def alerts(session_factory):
    """Five alerts, oldest first: ids 1..5 at T0, T0+1min, ..."""
    rows = [
        ("xgboost", "dos", "NEW", 0.97),
        ("xgboost", "web_attack", "NEW", 0.93),
        ("isolation_forest", "anomaly", "NEW", 0.71),
        ("snort", "web_attack", "CONFIRMED", 1.0),
        ("xgboost", "dos", "DISMISSED", 0.55),
    ]
    with session_factory() as db:
        flow = Flow(
            flow_uid="sensor-01-1730000000000-17",
            sensor_id="sensor-01",
            src_ip="192.168.56.10",
            src_port=51322,
            dst_ip="192.168.56.20",
            dst_port=80,
            protocol="tcp",
            duration_ms=842,
            bytes_in=1204,
            bytes_out=5310,
            features={"Flow Duration": 842000},
            captured_at=T0,
        )
        db.add(flow)
        db.flush()
        for i, (source, attack_type, status, confidence) in enumerate(rows):
            db.add(
                Alert(
                    alert_uuid=f"00000000-0000-4000-8000-00000000000{i + 1}",
                    flow_id=flow.flow_id,
                    source=source,
                    attack_type=attack_type,
                    model_confidence=confidence,
                    model_version=None if source == "snort" else "xgb-2026.11.1",
                    top_features=[] if source == "snort" else TOP_FEATURES,
                    snort=(
                        {"sid": 1000001, "msg": "SQL injection attempt", "priority": 1}
                        if source == "snort"
                        else None
                    ),
                    status=status,
                    created_at=T0 + timedelta(minutes=i),
                )
            )
        db.commit()


def test_requires_token(client, alerts):
    assert TestClient(app).get("/api/v1/alerts").status_code == 401


def test_list_is_newest_first(client, alerts):
    body = client.get("/api/v1/alerts").json()
    assert body["total"] == 5
    assert body["page"] == 1
    assert [item["id"] for item in body["items"]] == [5, 4, 3, 2, 1]


def test_list_item_follows_alert_format(client, alerts):
    item = client.get("/api/v1/alerts", params={"attack_type": "anomaly"}).json()["items"][0]
    assert item["alert_id"] == "00000000-0000-4000-8000-000000000003"
    assert item["schema_version"] == "1.0"
    assert item["sensor_id"] == "sensor-01"
    assert item["source"] == "isolation_forest"
    assert item["model_confidence"] == 0.71
    assert item["status"] == "NEW"
    assert item["flow"]["flow_id"] == "sensor-01-1730000000000-17"
    assert item["flow"]["src_ip"] == "192.168.56.10"
    assert item["flow"]["src_port"] == 51322
    assert item["flow"]["dst_port"] == 80
    assert "features" not in item["flow"]
    assert "snort" not in item


def test_pagination(client, alerts):
    first = client.get("/api/v1/alerts", params={"page": 1, "page_size": 2}).json()
    third = client.get("/api/v1/alerts", params={"page": 3, "page_size": 2}).json()
    assert [item["id"] for item in first["items"]] == [5, 4]
    assert [item["id"] for item in third["items"]] == [1]
    assert first["total"] == third["total"] == 5
    assert client.get("/api/v1/alerts", params={"page": 4, "page_size": 2}).json()["items"] == []


@pytest.mark.parametrize(
    ("params", "expected_ids"),
    [
        ({"attack_type": "dos"}, [5, 1]),
        ({"source": "xgboost"}, [5, 2, 1]),
        ({"status": "NEW"}, [3, 2, 1]),
        ({"source": "xgboost", "attack_type": "dos", "status": "NEW"}, [1]),
        ({"attack_type": "botnet"}, []),
    ],
)
def test_filters(client, alerts, params, expected_ids):
    body = client.get("/api/v1/alerts", params=params).json()
    assert [item["id"] for item in body["items"]] == expected_ids
    assert body["total"] == len(expected_ids)


@pytest.mark.parametrize(
    "params", [{"attack_type": "nope"}, {"source": "nope"}, {"page": 0}, {"page_size": 1000}]
)
def test_invalid_query_is_rejected(client, alerts, params):
    assert client.get("/api/v1/alerts", params=params).status_code == 422


def test_get_alert_returns_top_features(client, alerts):
    body = client.get("/api/v1/alerts/2").json()
    assert body["id"] == 2
    assert body["attack_type"] == "web_attack"
    assert body["model_version"] == "xgb-2026.11.1"
    assert body["top_features"] == TOP_FEATURES
    assert body["timestamp"].startswith("2026-11-01T10:01:00")


def test_get_alert_by_uuid(client, alerts):
    body = client.get("/api/v1/alerts/00000000-0000-4000-8000-000000000004").json()
    assert body["id"] == 4
    assert body["source"] == "snort"
    assert body["snort"] == {"sid": 1000001, "msg": "SQL injection attempt", "priority": 1}
    assert body["model_confidence"] == 1.0


def test_get_unknown_alert_is_404(client, alerts):
    assert client.get("/api/v1/alerts/999").status_code == 404
    assert client.get("/api/v1/alerts/not-an-alert").status_code == 404
