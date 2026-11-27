"""Run one agent or all agents:  python -m agents.run threat_detection | all"""

import sys
import threading

from agents.ai_agent_monitor.main import AIAgentTrafficMonitor
from agents.collaboration_decision.main import CollaborationDecisionAgent
from agents.explainability.main import ExplainabilityAgent
from agents.learning.main import LearningAdaptationEngine
from agents.prevention_response.main import PreventionResponseAgent
from agents.threat_detection.main import ThreatDetectionAgent
from agents.traffic_monitor.main import TrafficMonitoringAgent

AGENTS = {
    "traffic_monitor": TrafficMonitoringAgent,
    "threat_detection": ThreatDetectionAgent,
    "collaboration_decision": CollaborationDecisionAgent,
    "explainability": ExplainabilityAgent,
    "prevention_response": PreventionResponseAgent,
    "learning": LearningAdaptationEngine,
    "ai_agent_monitor": AIAgentTrafficMonitor,
}


def main():
    which = sys.argv[1] if len(sys.argv) > 1 else "all"
    names = list(AGENTS) if which == "all" else [which]
    threads = [threading.Thread(target=AGENTS[n]().run, name=n, daemon=True) for n in names]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
