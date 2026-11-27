# Database (PostgreSQL)

Fifteen tables; see `backend/app/db/models.py` for the authoritative definition.

| Table | Key columns |
|---|---|
| users | user_id PK, username, password_hash, role, is_active, created_at |
| flows | flow_id PK, flow_uid, sensor_id, src_ip, src_port, dst_ip, dst_port, protocol, duration_ms, packets_in, packets_out, bytes_in, bytes_out, features jsonb, captured_at |
| alerts | alert_id PK, alert_uuid, flow_id FK, incident_id FK, profile_id FK, source, attack_type, model_confidence, model_version, top_features jsonb, snort jsonb, status, created_at |
| incidents | incident_id PK, title, src_ip, target_ip, confidence, severity, status, mitre_technique, assignee_id FK, opened_at, closed_at |
| incident_notes | note_id PK, incident_id FK, user_id FK, note, created_at |
| explanations | explanation_id PK, incident_id FK, feature_attribution jsonb, plain_text, evidence_trail, created_at |
| response_actions | action_id PK, incident_id FK, action_type, target_ip, status, approved_by FK, executed_at, expires_at |
| whitelist | whitelist_id PK, ip_or_cidr, description, added_by FK |
| model_versions | model_id PK, model_type, version, file_path, metrics jsonb, is_active, trained_at |
| training_samples | sample_id PK, alert_id FK, label, labelled_by FK, used_in_model FK, labelled_at |
| ai_agent_profiles | profile_id PK, agent_name, host_ip, known_destinations jsonb, avg_upload_bytes, active_hours, updated_at |
| threat_intel | indicator PK, indicator_type, reputation_score, source, fetched_at |
| notifications | notification_id PK, incident_id FK, channel, recipient, sent_at |
| audit_logs | log_id PK, user_id FK, action, details jsonb, logged_at |
| reports | report_id PK, period_start, period_end, format, file_path, generated_by FK, generated_at |

Flows are stored only when flagged; benign traffic is kept as aggregated counters.

`flows.flow_uid` is the `flow_id` of the FlowRecord message and `alerts.alert_uuid` the `alert_id`
of the Alert message (docs/alert_format.md); the integer keys are internal to the database.
