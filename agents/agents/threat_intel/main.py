"""Module 12 - IP / domain reputation lookup with a local cache; called by the decision agent (FR-25..FR-27)."""

from agents.common.base import BaseAgent


class ThreatIntelEnrichment(BaseAgent):
    name = "threat_intel"
    input_stream = None
    output_stream = None

    def handle(self, message: dict) -> dict | None:
        # TODO: implement - see docs/alert_format.md for the message shapes
        self.log.info("received message: %s", list(message)[:5])
        return None


if __name__ == "__main__":
    ThreatIntelEnrichment().run()
