"""Module 1 - tails CICFlowMeter CSV output and the Snort alert file, builds FlowRecord messages (FR-01..FR-05)."""

from agents.common.base import BaseAgent


class TrafficMonitoringAgent(BaseAgent):
    name = "traffic_monitor"
    input_stream = None
    output_stream = "flows"

    def handle(self, message: dict) -> dict | None:
        # TODO: implement - see docs/alert_format.md for the message shapes
        self.log.info("received message: %s", list(message)[:5])
        return None


if __name__ == "__main__":
    TrafficMonitoringAgent().run()
