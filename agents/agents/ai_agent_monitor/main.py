"""Module 10 - identifies LLM / MCP traffic, keeps per-agent baselines, raises agent_hijack alerts (FR-16..FR-19)."""

from agents.common.base import BaseAgent


class AIAgentTrafficMonitor(BaseAgent):
    name = "ai_agent_monitor"
    input_stream = "flows"
    output_stream = "alerts"

    def handle(self, message: dict) -> dict | None:
        # TODO: implement - see docs/alert_format.md for the message shapes
        self.log.info("received message: %s", list(message)[:5])
        return None


if __name__ == "__main__":
    AIAgentTrafficMonitor().run()
