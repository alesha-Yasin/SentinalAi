"""Decision logic of the detection agent, with tiny fake models in place of the trained ones."""

import uuid

import numpy as np
import pytest

from agents.threat_detection.detector import Detector, InvalidFlow

FEATURES = ["Dst Port", "Flow Duration", "Tot Fwd Pkts"]
CLASSES = ["benign", "dos", "web_attack"]


class FakeXGB:
    """Returns fixed class probabilities and remembers the vectors it was asked to score."""

    version = "xgb-test"
    feature_names = FEATURES
    classes = CLASSES

    def __init__(self, proba, thresholds=None):
        self.proba = np.array(proba, dtype=float)
        self.seen = []
        if thresholds is not None:
            self.thresholds = thresholds  # a model without thresholds.json has none

    def predict_proba(self, x):
        self.seen.append(x.copy())
        return self.proba

    def top_features(self, x, class_index):
        return [
            {"name": name, "value": float(x[0, i]), "contribution": 0.1 * (i + 1)}
            for i, name in enumerate(FEATURES)
        ]


class FakeIso:
    version = "iso-test"
    feature_names = FEATURES
    threshold = 0.60

    def __init__(self, score):
        self.score = score
        self.calls = 0

    def anomaly_score(self, x):
        self.calls += 1
        return self.score

    def top_features(self, x):
        return [{"name": "Flow Duration", "value": float(x[0, 1]), "contribution": 0.2}]


def flow(**overrides):
    record = {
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
        "features": {"Dst Port": 80, "Flow Duration": 842000, "Tot Fwd Pkts": 12},
        "snort_alerts": [],
    }
    record.update(overrides)
    return record


SNORT = {
    "sid": 1000001,
    "gid": 1,
    "msg": "SQL injection attempt",
    "priority": 1,
    "classification": "web-application-attack",
}


def test_benign_flow_raises_no_alert():
    detector = Detector(FakeXGB([0.95, 0.03, 0.02]), FakeIso(0.40))
    assert detector.score(flow()) == []


def test_xgboost_alert_follows_the_alert_format():
    detector = Detector(FakeXGB([0.05, 0.93, 0.02]), FakeIso(0.99))
    alerts = detector.score(flow())
    assert len(alerts) == 1
    alert = alerts[0]
    assert uuid.UUID(alert["alert_id"]).version == 4
    assert alert["schema_version"] == "1.0"
    assert alert["timestamp"].endswith("Z")
    assert alert["sensor_id"] == "sensor-01"
    assert alert["source"] == "xgboost"
    assert alert["attack_type"] == "dos"
    assert alert["model_confidence"] == 0.93
    assert alert["model_version"] == "xgb-test"
    assert alert["status"] == "NEW"
    assert [f["name"] for f in alert["top_features"]] == FEATURES
    assert alert["flow"]["flow_id"] == "sensor-01-1730000000000-17"
    assert alert["flow"]["src_ip"] == "192.168.56.10"
    assert alert["flow"]["bytes_out"] == 5310
    assert "features" not in alert["flow"]
    assert "snort_alerts" not in alert["flow"]
    assert "snort" not in alert


def test_isolation_forest_is_not_asked_when_xgboost_alerted():
    iso = FakeIso(0.99)
    alerts = Detector(FakeXGB([0.05, 0.93, 0.02]), iso).score(flow())
    assert [a["source"] for a in alerts] == ["xgboost"]
    assert iso.calls == 0


@pytest.mark.parametrize(("probability", "alerted"), [(0.5, True), (0.4999, False)])
def test_xgboost_probability_threshold(probability, alerted):
    rest = (1 - probability) / 2
    detector = Detector(FakeXGB([rest, probability, rest]), FakeIso(0.10))
    assert bool(detector.score(flow())) is alerted


@pytest.mark.parametrize(("probability", "alerted"), [(0.9, True), (0.95, True), (0.8999, False)])
def test_the_threshold_of_the_predicted_class_is_applied(probability, alerted):
    rest = (1 - probability) / 2
    detector = Detector(FakeXGB([rest, probability, rest], {"dos": 0.9, "web_attack": 0.6}), FakeIso(0.10))
    alerts = detector.score(flow())
    assert bool(alerts) is alerted
    if alerted:
        assert (alerts[0]["attack_type"], alerts[0]["model_confidence"]) == ("dos", probability)


def test_every_class_has_its_own_threshold():
    thresholds = {"dos": 0.9, "web_attack": 0.6}
    web = Detector(FakeXGB([0.15, 0.15, 0.70], thresholds), None).score(flow())
    assert [a["attack_type"] for a in web] == ["web_attack"]  # 0.70 is enough for web_attack
    assert Detector(FakeXGB([0.15, 0.70, 0.15], thresholds), None).score(flow()) == []  # not for dos


@pytest.mark.parametrize("thresholds", [None, {}, {"web_attack": 0.99}])
def test_a_class_without_a_threshold_alerts_at_the_default(thresholds):
    # no thresholds.json, an empty one, or one that does not list the predicted class: 0.5
    assert len(Detector(FakeXGB([0.25, 0.5, 0.25], thresholds), None).score(flow())) == 1
    assert Detector(FakeXGB([0.26, 0.4999, 0.2401], thresholds), None).score(flow()) == []


def test_a_flow_below_its_class_threshold_goes_to_the_isolation_forest():
    thresholds = {"dos": 0.9}
    iso = FakeIso(0.80)
    alerts = Detector(FakeXGB([0.1, 0.8, 0.1], thresholds), iso).score(flow())
    assert [(a["source"], a["attack_type"]) for a in alerts] == [("isolation_forest", "anomaly")]
    assert iso.calls == 1
    # and a Snort alert for that flow is not given the class the classifier did not report
    unknown = {"sid": 7, "msg": "odd traffic", "priority": 3, "classification": "misc-activity"}
    snort = Detector(FakeXGB([0.1, 0.8, 0.1], thresholds), None).score(flow(snort_alerts=[unknown]))
    assert [(a["source"], a["attack_type"]) for a in snort] == [("snort", "anomaly")]


def test_anomaly_alert_when_xgboost_says_benign():
    detector = Detector(FakeXGB([0.90, 0.06, 0.04]), FakeIso(0.65))
    alerts = detector.score(flow())
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["source"] == "isolation_forest"
    assert alert["attack_type"] == "anomaly"
    assert alert["model_confidence"] == 0.65
    assert alert["model_version"] == "iso-test"
    assert alert["top_features"][0]["name"] == "Flow Duration"


def test_anomaly_confidence_is_capped_below_the_throttle_tier():
    benign_verdict = [0.90, 0.06, 0.04]
    for score in (0.72, 0.95, 1.0):
        alert = Detector(FakeXGB(benign_verdict), FakeIso(score)).score(flow())[0]
        assert alert["source"] == "isolation_forest"
        assert alert["model_confidence"] == 0.69  # < 0.70: ALERT_ONLY in the response policy
    assert Detector(FakeXGB(benign_verdict), FakeIso(0.69)).score(flow())[0]["model_confidence"] == 0.69
    custom = Detector(FakeXGB(benign_verdict), FakeIso(0.95), anomaly_confidence_cap=0.5)
    assert custom.score(flow())[0]["model_confidence"] == 0.5


def test_the_cap_does_not_touch_xgboost_or_snort_alerts():
    alerts = Detector(FakeXGB([0.02, 0.03, 0.95]), FakeIso(0.99)).score(flow(snort_alerts=[SNORT]))
    assert [(a["source"], a["model_confidence"]) for a in alerts] == [("xgboost", 0.95), ("snort", 1.0)]


def test_anomaly_score_at_the_threshold_is_not_flagged():
    assert Detector(FakeXGB([0.90, 0.06, 0.04]), FakeIso(0.60)).score(flow()) == []


def test_weak_attack_prediction_still_goes_to_the_isolation_forest():
    # dos is the most likely class but below 0.5: no xgboost alert, the anomaly path decides
    alerts = Detector(FakeXGB([0.30, 0.45, 0.25]), FakeIso(0.80)).score(flow())
    assert [a["source"] for a in alerts] == ["isolation_forest"]
    assert Detector(FakeXGB([0.30, 0.45, 0.25]), FakeIso(0.20)).score(flow()) == []


def test_snort_alert_has_confidence_one():
    detector = Detector(FakeXGB([0.95, 0.03, 0.02]), FakeIso(0.10))
    alerts = detector.score(flow(snort_alerts=[SNORT]))
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["source"] == "snort"
    assert alert["model_confidence"] == 1.0
    assert alert["attack_type"] == "web_attack"
    assert alert["snort"] == {"sid": 1000001, "msg": "SQL injection attempt", "priority": 1}
    assert "model_version" not in alert
    assert alert["top_features"] == []


def test_snort_and_xgboost_alerts_for_the_same_flow():
    detector = Detector(FakeXGB([0.02, 0.03, 0.95]), FakeIso(0.99))
    alerts = detector.score(flow(snort_alerts=[SNORT]))
    assert [a["source"] for a in alerts] == ["xgboost", "snort"]
    assert len({a["alert_id"] for a in alerts}) == 2


def test_snort_alert_with_unknown_classification():
    unknown = {"sid": 7, "msg": "odd traffic", "priority": 3, "classification": "misc-activity"}
    benign = Detector(FakeXGB([0.95, 0.03, 0.02]), FakeIso(0.10)).score(flow(snort_alerts=[unknown]))
    assert [a["attack_type"] for a in benign] == ["anomaly"]
    flagged = Detector(FakeXGB([0.05, 0.93, 0.02]), FakeIso(0.10)).score(flow(snort_alerts=[unknown]))
    assert [(a["source"], a["attack_type"]) for a in flagged] == [("xgboost", "dos"), ("snort", "dos")]


def test_duplicate_snort_signatures_give_one_alert():
    alerts = Detector().score(flow(snort_alerts=[SNORT, dict(SNORT), {"msg": "no sid"}, "junk"]))
    assert len(alerts) == 1


def test_missing_features_are_scored_as_zero():
    xgb = FakeXGB([0.95, 0.03, 0.02])
    Detector(xgb, None).score(flow(features={"Tot Fwd Pkts": 12}))
    assert xgb.seen[0].tolist() == [[0.0, 0.0, 12.0]]


def test_detector_works_with_one_model_only():
    assert Detector(None, FakeIso(0.90)).score(flow())[0]["source"] == "isolation_forest"
    assert Detector(FakeXGB([0.05, 0.93, 0.02]), None).score(flow())[0]["source"] == "xgboost"
    assert Detector(None, None).score(flow()) == []


def test_sensor_id_falls_back_to_the_agent_setting():
    record = flow()
    del record["sensor_id"]
    alert = Detector(FakeXGB([0.05, 0.93, 0.02]), None, sensor_id="sensor-07").score(record)[0]
    assert alert["sensor_id"] == "sensor-07"


@pytest.mark.parametrize(
    "message",
    [
        None,
        "text",
        42,
        [],
        {},
        {"flow_id": "x"},
        {"features": [1, 2]},
        {"features": {}, "snort_alerts": []},
        {"features": {"Dst Port": 80}, "snort_alerts": "nope"},
    ],
)
def test_bad_messages_are_rejected(message):
    with pytest.raises(InvalidFlow):
        Detector(FakeXGB([0.05, 0.93, 0.02]), FakeIso(0.90)).score(message)
