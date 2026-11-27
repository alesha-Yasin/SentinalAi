"""Module 4 - SHAP feature attribution and a facts-only plain-language explanation from the local LLM (FR-28..FR-31)."""

from agents.common.base import BaseAgent


class ExplainabilityAgent(BaseAgent):
    name = "explainability"
    input_stream = "incidents"
    output_stream = "explained"

    def handle(self, message: dict) -> dict | None:
        # TODO: implement - see docs/alert_format.md for the message shapes
        self.log.info("received message: %s", list(message)[:5])
        return None


if __name__ == "__main__":
    ExplainabilityAgent().run()
