# Architecture

## Two-speed pipeline

```
Monitored network -> Sensor (Snort 3 + CICFlowMeter)
      -> Traffic Monitoring Agent        (FlowRecord)                 stream: flows
      -> Threat Detection Agent          (XGBoost + Isolation Forest)  stream: alerts
      -> Collaboration & Decision Agent  (correlate -> Incident)       stream: incidents
         |-> Threat Intel Enrichment     (reputation)
      -> Explainability Agent            (SHAP + local LLM text)       stream: explained
      -> Prevention & Response Agent     (BLOCK / THROTTLE / ALERT_ONLY, rollback, whitelist)
      -> PostgreSQL  <-> FastAPI backend <-> React dashboard (REST + WebSocket)
```

The fast path (sensor + detection agent) must keep up with line rate; the slow path (reasoning
agents) runs asynchronously on flagged alerts only. Agents communicate through Redis streams
(`agents/common/queue.py`) and persist state in PostgreSQL (`backend/app/db/models.py`).

## Packages

| Package | Contents |
|---------|----------|
| capture | Traffic Monitoring Agent, Snort alert reader, flow feature extractor |
| detection | Threat Detection Agent, AI-Agent Traffic Monitor, model registry |
| reasoning | Collaboration & Decision Agent, Threat Intelligence Enrichment, Explainability Agent |
| response | Prevention & Response Agent, rollback scheduler, whitelist policy |
| learning | Learning & Adaptation Engine, shadow evaluator |
| backend | FastAPI REST + WebSocket, auth/RBAC, incident, report and notification services |
| dashboard | React web application |
| storage | PostgreSQL, Redis |

## Response policy (defaults, configurable in `.env`)

| Incident confidence | Action | Needs approval |
|---|---|---|
| >= 0.90 | BLOCK source IP (iptables), rollback after `ROLLBACK_MINUTES` unless confirmed | no |
| 0.70 - 0.89 | THROTTLE (rate-limit) source IP, same rollback | no |
| < 0.70 | ALERT_ONLY, action proposed in the approval queue | yes |
| target on whitelist | ALERT_ONLY always | - |

`SENTINEL_DRY_RUN=true` logs the firewall command instead of running it.

## Human-gated learning loop

confirm / dismiss -> training_samples -> scheduled retraining -> shadow evaluation on the held-out
benchmark -> benchmark gate (new model must not be worse on F1 and false-positive rate) -> admin
promotes -> model_versions.is_active switches -> detection agent reloads -> rollback available.

## Model and data notes

* Features: CICFlowMeter flow features (see `ml/features/cicflowmeter_features.md`).
* Known classes: dos, ddos, brute_force, botnet, port_scan, web_attack, infiltration (+ benign).
* Anomaly path: Isolation Forest trained on benign flows; score above threshold -> `anomaly`.
* AI-agent traffic: flows to known LLM / MCP endpoints and long-lived JSON-RPC style sessions are
  profiled per source host; deviations (new destination, upload spike, off-hours) -> `agent_hijack`.
