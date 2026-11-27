"""Module 2 - scores each FlowRecord with the active XGBoost + Isolation Forest models and publishes Alerts (FR-06..FR-10)."""

from pathlib import Path

from agents.common.base import BaseAgent
from agents.common.db import engine
from agents.common.settings import settings
from agents.threat_detection.detector import ANOMALY_CONFIDENCE_CAP, Detector, InvalidFlow
from agents.threat_detection.models import default_models_dir, load_models
from agents.threat_detection.store import AlertStore, flow_row

LOG_EVERY = 1000


class ThreatDetectionAgent(BaseAgent):
    name = "threat_detection"
    input_stream = "flows"
    output_stream = "alerts"

    def __init__(self):
        super().__init__()
        models_dir = Path(settings.models_dir) if settings.models_dir else default_models_dir()
        xgb_model, iso_model = load_models(engine, models_dir)
        self.detector = Detector(
            xgb_model,
            iso_model,
            sensor_id=settings.sensor_id,
            # stays under the throttle tier also when MEDIUM_CONF_THRESHOLD is lowered
            anomaly_confidence_cap=min(ANOMALY_CONFIDENCE_CAP, settings.medium_conf_threshold - 0.01),
        )
        self.store = AlertStore(engine)
        try:
            self.store.check()
        except Exception as e:
            self.log.error("tables flows / alerts not available, alerts cannot be stored: %s", e)
        # flagged flows are stored; benign traffic is only counted
        self.flows_seen = 0
        self.benign_flows = 0
        self.alerts_raised = 0
        self.bad_messages = 0

    def handle(self, message: dict) -> dict | None:
        try:
            alerts = self.detector.score(message)
            flow_values = flow_row(message) if alerts else None
        except InvalidFlow as e:
            self.bad_messages += 1
            self.log.warning("skipping bad message: %s", e)
            return None
        self.flows_seen += 1
        if not alerts:
            self.benign_flows += 1
        try:
            if alerts:
                self.store.save(flow_values, alerts)
                for alert in alerts:
                    self.q.publish(self.output_stream, alert)
                self.alerts_raised += len(alerts)
        finally:
            if self.flows_seen % LOG_EVERY == 0:
                self.log.info(
                    "flows=%d benign=%d alerts=%d bad_messages=%d",
                    self.flows_seen,
                    self.benign_flows,
                    self.alerts_raised,
                    self.bad_messages,
                )
        return None


if __name__ == "__main__":
    ThreatDetectionAgent().run()
