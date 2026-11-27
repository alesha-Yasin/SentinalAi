# Alert and message formats (schema_version 1.0)

All messages exchanged between agents (Redis streams) and stored by the backend use the JSON
structures below. Field names are `snake_case`; timestamps are ISO-8601 UTC.

## 1. FlowRecord  (stream `flows`)

| Field | Type | Notes |
|---|---|---|
| flow_id | string | `<sensor_id>-<epoch_ms>-<n>` |
| sensor_id | string | from `.env` |
| src_ip, dst_ip | string | IPv4 / IPv6 |
| src_port, dst_port | int | |
| protocol | string | tcp / udp / icmp |
| start_time | string | ISO-8601 |
| duration_ms | int | |
| packets_in, packets_out, bytes_in, bytes_out | int | |
| features | object | CICFlowMeter feature name -> number (about 80 keys) |
| snort_alerts | array | `[{sid, gid, msg, priority, classification}]`, may be empty |

```json
{"flow_id": "sensor-01-1730000000000-17", "sensor_id": "sensor-01",
 "src_ip": "192.168.56.10", "src_port": 51322, "dst_ip": "192.168.56.20", "dst_port": 80,
 "protocol": "tcp", "start_time": "2026-10-27T10:15:02Z", "duration_ms": 842,
 "packets_in": 9, "packets_out": 12, "bytes_in": 1204, "bytes_out": 5310,
 "features": {"Flow Duration": 842000, "Tot Fwd Pkts": 12, "Tot Bwd Pkts": 9, "Flow Byts/s": 7730.4},
 "snort_alerts": [{"sid": 1000001, "gid": 1, "msg": "SQL injection attempt", "priority": 1,
                   "classification": "web-application-attack"}]}
```

## 2. Alert  (stream `alerts`)

| Field | Type | Notes |
|---|---|---|
| alert_id | string | uuid4 |
| schema_version | string | "1.0" |
| timestamp | string | when scored |
| sensor_id | string | |
| source | enum | `snort` \| `xgboost` \| `isolation_forest` \| `ai_agent_monitor` |
| flow | object | FlowRecord without the `features` map (ids, addresses, counters) |
| attack_type | enum | `benign` `dos` `ddos` `brute_force` `botnet` `port_scan` `web_attack` `infiltration` `anomaly` `agent_hijack` |
| model_confidence | number | 0-1 (class probability, or normalised anomaly score capped at 0.69; 1.0 for Snort) |
| model_version | string | e.g. `xgb-2026.10.1` |
| top_features | array | `[{name, value, contribution}]`, 5 items, SHAP contributions |
| snort | object | `{sid, msg, priority}` when source is snort |
| agent_profile_id | int | only for `ai_agent_monitor` |
| status | enum | NEW \| CORRELATED \| CONFIRMED \| DISMISSED |

The `attack_type` of an `xgboost` alert is one of the classes the active model was trained on, so
not every value of the enum comes from every model. A model prepared with the class configuration
of `ml/prepare_dataset.py` (`ml/README.md`) has one class `dos` for DoS and DDoS flows and no class
`infiltration`: the features of a single flow do not show whether one source or many attack a
target. `ddos` and `infiltration` stay in the enum. `ddos` is meant for the incident level, where
the correlation agent can see that many sources hit one target.

```json
{"alert_id": "8d0b9f1e-5c1a-4d2b-9b7e-2f6a1c3d4e5f", "schema_version": "1.0",
 "timestamp": "2026-10-27T10:15:03Z", "sensor_id": "sensor-01", "source": "xgboost",
 "flow": {"flow_id": "sensor-01-1730000000000-17", "src_ip": "192.168.56.10", "src_port": 51322,
          "dst_ip": "192.168.56.20", "dst_port": 80, "protocol": "tcp", "duration_ms": 842,
          "bytes_in": 1204, "bytes_out": 5310},
 "attack_type": "web_attack", "model_confidence": 0.93, "model_version": "xgb-2026.10.1",
 "top_features": [{"name": "Fwd Pkt Len Max", "value": 1460, "contribution": 0.31},
                  {"name": "Flow Byts/s", "value": 7730.4, "contribution": 0.22},
                  {"name": "Tot Fwd Pkts", "value": 12, "contribution": 0.11},
                  {"name": "Fwd PSH Flags", "value": 1, "contribution": 0.09},
                  {"name": "Init Fwd Win Byts", "value": 65535, "contribution": 0.05}],
 "snort": {"sid": 1000001, "msg": "SQL injection attempt", "priority": 1},
 "status": "NEW"}
```

## 3. Incident  (stream `incidents`, then `explained`)

| Field | Type | Notes |
|---|---|---|
| incident_id | int | |
| title | string | e.g. "Web attack from 192.168.56.10 against 192.168.56.20" |
| created_at | string | |
| src_ip, target_ip | string | |
| alert_ids | array | all correlated alert ids |
| confidence | number | 0-1, combined from alert confidences, Snort corroboration and reputation |
| severity | enum | LOW \| MEDIUM \| HIGH \| CRITICAL |
| status | enum | NEW \| TRIAGED \| PENDING_APPROVAL \| CONTAINED \| RESOLVED \| DISMISSED |
| mitre | object | `{tactic, technique_id, technique_name}` |
| threat_intel | object | `{src_ip_score, dst_ip_score, sources[]}` |
| explanation | object | `{feature_attribution[], plain_text, evidence_trail[]}` (filled by Explainability Agent) |
| actions | array | ResponseAction ids |

`model_confidence` is the probability from one model for one flow. Incident `confidence` is the
decision agent's combined score for the whole incident (several alerts, Snort corroboration,
reputation) and is the value the response policy uses.

## 4. ResponseAction  (stream `actions`)

| Field | Type | Notes |
|---|---|---|
| action_id | int | |
| incident_id | int | |
| action_type | enum | BLOCK \| THROTTLE \| ALERT_ONLY |
| target_ip | string | |
| decided_by | string | `auto` or the approving user id |
| confidence_at_decision | number | |
| status | enum | PENDING \| ACTIVE \| EXPIRED \| CONFIRMED \| REVERTED |
| executed_at, expires_at, reverted_at | string | |
| dry_run | bool | true when `SENTINEL_DRY_RUN` was on |

Decision table (defaults): confidence >= 0.90 -> BLOCK (auto); 0.70-0.89 -> THROTTLE (auto);
< 0.70 -> ALERT_ONLY and queued for approval; whitelisted target -> ALERT_ONLY always; every
executed action gets `expires_at = executed_at + ROLLBACK_MINUTES` and is reverted on expiry unless
an analyst confirms it.

## 5. Feedback  (stream `feedback`)

`{alert_id, verdict: "confirm" | "dismiss", label, analyst_id, timestamp}` -> becomes a row in
`training_samples` with `label` (the corrected attack_type, or `benign` on dismiss).

## 6. Wazuh-compatible export (`GET /api/v1/export/wazuh`, JSON lines)

```json
{"timestamp": "2026-10-27T10:15:04Z",
 "rule": {"id": "100201", "level": 11, "description": "SentinelAI: web_attack incident (confidence 0.93)",
          "mitre": {"id": ["T1190"], "tactic": ["Initial Access"], "technique": ["Exploit Public-Facing Application"]}},
 "agent": {"id": "001", "name": "sensor-01", "ip": "192.168.56.30"},
 "data": {"srcip": "192.168.56.10", "srcport": "51322", "dstip": "192.168.56.20", "dstport": "80",
          "protocol": "tcp", "attack_type": "web_attack", "confidence": "0.93"},
 "full_log": "SentinelAI incident 42: web_attack 192.168.56.10 -> 192.168.56.20 (HIGH)"}
```

Severity to Wazuh rule level: LOW -> 5, MEDIUM -> 8, HIGH -> 11, CRITICAL -> 13.
Rule ids: 100200 + attack_type index. Syslog line (RFC 5424 style):
`<134>1 2026-10-27T10:15:04Z sentinelai - - - sentinelai: incident=42 type=web_attack src=192.168.56.10 dst=192.168.56.20 severity=HIGH confidence=0.93 action=BLOCK`
