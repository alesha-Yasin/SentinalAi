# REST and WebSocket API (prefix `/api/v1`, JWT bearer auth, RBAC)

Roles: ADMIN, ANALYST, VIEWER. Interactive docs at `http://localhost:8000/docs`.

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | /auth/login | - | returns access token |
| POST | /auth/logout | any | |
| GET/POST/PATCH | /users | ADMIN | manage users and roles |
| GET | /flows | ANALYST+ | recent flow records |
| GET | /alerts | VIEWER+ | list alerts, newest first; query: `page`, `page_size`, `attack_type`, `source`, `status` |
| GET | /alerts/{id} | VIEWER+ | one stored alert with `top_features` (`id` or the alert uuid) |
| POST | /alerts/{id}/confirm, /alerts/{id}/dismiss | ANALYST+ | feedback (UC-09) |
| GET | /incidents, /incidents/{id} | VIEWER+ | |
| PATCH | /incidents/{id} | ANALYST+ | status, assignee |
| POST | /incidents/{id}/notes | ANALYST+ | |
| GET | /incidents/{id}/explanation | VIEWER+ | SHAP + text + evidence trail |
| GET | /actions | ANALYST+ | approval queue |
| POST | /actions/{id}/approve, /actions/{id}/revert | ANALYST+ | UC-05 |
| GET/POST/DELETE | /whitelist | ADMIN | UC-11 |
| GET | /models | ADMIN | model versions and metrics |
| POST | /models/{id}/promote, /models/{id}/rollback | ADMIN | UC-10 |
| GET/POST | /agent-profiles | ANALYST+ | AI-agent baselines |
| GET | /threat-intel/{indicator} | ANALYST+ | cached reputation |
| GET | /notifications | ANALYST+ | |
| GET/POST | /reports | ANALYST+ | UC-12 |
| GET | /audit | ADMIN | |
| GET | /export/wazuh | ADMIN | JSON lines export |
| WS | /ws/alerts | VIEWER+ | live alerts and incident updates |
