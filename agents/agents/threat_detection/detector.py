"""Decision logic of the Threat Detection Agent: one FlowRecord in, zero or more Alerts out.

Rules (message shapes in docs/alert_format.md):

* XGBoost - the predicted class is not benign and its probability is at least the alert
  threshold of that class: the value in thresholds.json of the model, or 0.5 for a class that is
  not listed there and for a model without that file
  -> Alert(source="xgboost", attack_type=<class>, model_confidence=<probability>).
* Isolation Forest - XGBoost raised no alert for the flow and the anomaly score is above the
  model threshold -> Alert(source="isolation_forest", attack_type="anomaly",
  model_confidence=<normalised score, at most the anomaly cap>).
* Snort - every Snort alert carried by the FlowRecord
  -> Alert(source="snort", model_confidence=1.0).
"""

import uuid
from datetime import datetime, timezone

import numpy as np

from agents.threat_detection.features import build_feature_vector

SCHEMA_VERSION = "1.0"
BENIGN = "benign"
ANOMALY = "anomaly"
ALERT_PROBABILITY = 0.5  # alert threshold of a class without one in thresholds.json
# The Isolation Forest flagged none of the attack rows it was evaluated on (docs/evaluation.md), so
# an anomaly alert must not trigger a response on its own. Its confidence stays below 0.70, the
# lowest confidence at which the response policy acts without approval: anomaly alerts are ALERT_ONLY.
ANOMALY_CONFIDENCE_CAP = 0.69
# the Alert `flow` object: the FlowRecord without the `features` map
FLOW_FIELDS = (
    "flow_id",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "start_time",
    "duration_ms",
    "packets_in",
    "packets_out",
    "bytes_in",
    "bytes_out",
)
# Snort classification (classification.config) -> attack_type
SNORT_ATTACK_TYPES = {
    "web-application-attack": "web_attack",
    "web-application-activity": "web_attack",
    "attempted-dos": "dos",
    "successful-dos": "dos",
    "denial-of-service": "dos",
    "attempted-recon": "port_scan",
    "successful-recon-limited": "port_scan",
    "successful-recon-largescale": "port_scan",
    "network-scan": "port_scan",
    "trojan-activity": "botnet",
    "malware-cnc": "botnet",
    "unsuccessful-user": "brute_force",
    "default-login-attempt": "brute_force",
    "suspicious-login": "brute_force",
}


class InvalidFlow(ValueError):
    """The message is not a usable FlowRecord."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Detector:
    """Scores FlowRecords with the loaded models. Either model may be None."""

    def __init__(
        self,
        xgb_model=None,
        iso_model=None,
        sensor_id: str = "sensor-01",
        anomaly_confidence_cap: float = ANOMALY_CONFIDENCE_CAP,
    ):
        self.xgb = xgb_model
        self.iso = iso_model
        self.sensor_id = sensor_id
        self.anomaly_confidence_cap = anomaly_confidence_cap

    def score(self, flow) -> list[dict]:
        """Alerts for one FlowRecord; an empty list means the flow is treated as benign."""
        if not isinstance(flow, dict):
            raise InvalidFlow(f"expected a FlowRecord object, got {type(flow).__name__}")
        features = flow.get("features")
        snort_alerts = flow.get("snort_alerts") or []
        if features is not None and not isinstance(features, dict):
            raise InvalidFlow("features is not an object")
        if not isinstance(snort_alerts, list):
            raise InvalidFlow("snort_alerts is not an array")
        if not features and not snort_alerts:
            raise InvalidFlow("no features and no snort_alerts")

        alerts: list[dict] = []
        xgb_attack = None
        if features and self.xgb is not None:
            x = build_feature_vector(features, self.xgb.feature_names)
            proba = np.asarray(self.xgb.predict_proba(x), dtype=np.float64)
            index = int(np.argmax(proba))
            predicted, probability = self.xgb.classes[index], float(proba[index])
            thresholds = getattr(self.xgb, "thresholds", None) or {}
            if predicted != BENIGN and probability >= thresholds.get(predicted, ALERT_PROBABILITY):
                xgb_attack = predicted
                alerts.append(
                    self._alert(
                        flow,
                        source="xgboost",
                        attack_type=predicted,
                        confidence=probability,
                        model_version=self.xgb.version,
                        top_features=self.xgb.top_features(x, index),
                    )
                )
        if features and self.iso is not None and xgb_attack is None:
            x = build_feature_vector(features, self.iso.feature_names)
            anomaly_score = float(self.iso.anomaly_score(x))
            if anomaly_score > self.iso.threshold:
                alerts.append(
                    self._alert(
                        flow,
                        source="isolation_forest",
                        attack_type=ANOMALY,
                        confidence=min(anomaly_score, self.anomaly_confidence_cap),
                        model_version=self.iso.version,
                        top_features=self.iso.top_features(x),
                    )
                )
        alerts.extend(self._snort_alerts(flow, snort_alerts, xgb_attack))
        return alerts

    def _snort_alerts(self, flow: dict, snort_alerts: list, xgb_attack: str | None) -> list[dict]:
        alerts, seen = [], set()
        for entry in snort_alerts:
            if not isinstance(entry, dict) or "sid" not in entry:
                continue
            key = (entry.get("gid", 1), entry["sid"])
            if key in seen:
                continue
            seen.add(key)
            classification = str(entry.get("classification") or "").strip().lower()
            alerts.append(
                self._alert(
                    flow,
                    source="snort",
                    # a signature class we cannot place: the classifier's verdict, else `anomaly`
                    attack_type=SNORT_ATTACK_TYPES.get(classification) or xgb_attack or ANOMALY,
                    confidence=1.0,
                    top_features=[],
                    snort={
                        "sid": entry["sid"],
                        "msg": entry.get("msg", ""),
                        "priority": entry.get("priority"),
                    },
                )
            )
        return alerts

    def _alert(
        self,
        flow: dict,
        *,
        source: str,
        attack_type: str,
        confidence: float,
        top_features: list[dict],
        model_version: str | None = None,
        snort: dict | None = None,
    ) -> dict:
        alert = {
            "alert_id": str(uuid.uuid4()),
            "schema_version": SCHEMA_VERSION,
            "timestamp": utc_now(),
            "sensor_id": flow.get("sensor_id") or self.sensor_id,
            "source": source,
            "flow": {name: flow[name] for name in FLOW_FIELDS if flow.get(name) is not None},
            "attack_type": attack_type,
            "model_confidence": round(min(max(confidence, 0.0), 1.0), 4),
            "model_version": model_version,
            "top_features": top_features,
            "snort": snort,
            "status": "NEW",
        }
        # model_version and snort only appear on the alerts they apply to
        return {name: value for name, value in alert.items() if value is not None}
