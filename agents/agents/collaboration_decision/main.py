"""Module 3 - correlates alerts into incidents, assigns confidence, severity and MITRE technique (FR-20..FR-24)."""

from agents.common.base import BaseAgent


class CollaborationDecisionAgent(BaseAgent):
    name = "collaboration_decision"
    input_stream = "alerts"
    output_stream = "incidents"

    def handle(self, message: dict) -> dict | None:
        # TODO: implement - see docs/alert_format.md for the message shapes
        self.log.info("received message: %s", list(message)[:5])
        return None


if __name__ == "__main__":
    CollaborationDecisionAgent().run()
