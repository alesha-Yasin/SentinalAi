"""Module 5 - tiered response (BLOCK / THROTTLE / ALERT_ONLY), whitelist check, rollback timer, DRY_RUN (FR-32..FR-37)."""

from agents.common.base import BaseAgent


class PreventionResponseAgent(BaseAgent):
    name = "prevention_response"
    input_stream = "explained"
    output_stream = "actions"

    def handle(self, message: dict) -> dict | None:
        # TODO: implement - see docs/alert_format.md for the message shapes
        self.log.info("received message: %s", list(message)[:5])
        return None


if __name__ == "__main__":
    PreventionResponseAgent().run()
