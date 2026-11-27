# Demo: replayed dataset flows become alerts

Start services -> replay -> list alerts. Run every command from the repository root unless a
step says otherwise.

## 0. Once: environment, dataset, models

Create a virtual environment in the repository root, activate it and install the packages.

Windows (cmd):

```
python -m venv .venv
.venv\Scripts\activate
python -m pip install -e "backend[dev]" -e "agents[dev]"
```

Linux:

```
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e "backend[dev]" -e "agents[dev]"
```

Activate the environment in every terminal you open for the steps below (`.venv\Scripts\activate`
on Windows, `source .venv/bin/activate` on Linux) and start the Python tools as `python -m ...`, so
that they run with the interpreter of that environment.

Download the CSE-CIC-IDS2018 CSV files into `ml/data/cse-cic-ids2018/` (`docs/datasets.md`),
then train and register the models (`ml/README.md`):

```
docker compose up -d postgres redis
python ml/prepare_dataset.py
python ml/train_xgboost.py --version xgb-2026.11.1
python ml/train_isoforest.py --version iso-2026.11.1
python ml/registry.py register --model ml/models/xgb-2026.11.1 --activate
python ml/registry.py register --model ml/models/iso-2026.11.1 --activate
```

`registry.py` creates the database tables if the database is still empty. Create the admin user
for the API (the password is printed once):

```
python scripts/seed_demo_data.py
```

## 1. Start the services

```
docker compose up -d postgres redis
```

Terminal 2, the API (http://localhost:8000, interactive docs at `/docs`):

```
cd backend
python -m uvicorn app.main:app --port 8000
```

Terminal 3, the Threat Detection Agent:

```
cd agents
python -m agents.run threat_detection
```

Wait for the two `loaded ... model` lines and `starting (input=flows output=alerts)`. Start the
agent before the replay: it reads the flows that arrive after it has joined the stream.

## 2. Replay dataset flows

```
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/<file>.csv --limit 2000
```

| Option | Meaning |
|---|---|
| `--limit N` | stop after N flows (0 = whole file) |
| `--rate R` | flows per second (default 20, 0 = as fast as possible) |
| `--label-filter "<label>"` | replay only the rows with this dataset label, e.g. `"DoS attacks-Hulk"` |
| `--sample N` | replay N rows drawn at random from the whole file (after `--label-filter`), in random order |
| `--seed S` | random seed of `--sample` (default 42); the same seed gives the same rows in the same order |
| `--sensor-id ID` | `sensor_id` of the replayed flows (default `replay`); one id per run makes its alerts easy to select |
| `--src-ip`, `--dst-ip` | addresses for files without address columns (default: lab attacker and victim) |

The 20-02-2018 file has the columns `Src IP`, `Src Port` and `Dst IP`. Its flows are replayed with
the addresses and the source port of their rows, so the alerts show the real attacker and victim
of the capture. The other nine files carry no addresses; their flows get `--src-ip` and
`--dst-ip`. The last line of the replay output says how many flows used which.

Most files start with benign traffic, so use `--label-filter` to see alerts quickly:

```
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv --label-filter "DoS attacks-Hulk" --limit 200 --rate 50
```

The agent logs its counters every 1000 flows:
`threat_detection INFO flows=2000 benign=... alerts=... bad_messages=0`.

## 3. List the alerts

In the browser: open http://localhost:8000/docs, press **Authorize**, log in as `admin`, then run
`GET /api/v1/alerts`.

From a terminal (PowerShell):

```
$login = Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/v1/auth/login -Body @{username="admin"; password="<password>"}
$headers = @{Authorization = "Bearer $($login.access_token)"}
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/alerts?page_size=5" -Headers $headers | ConvertTo-Json -Depth 6
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/alerts?source=xgboost&attack_type=dos" -Headers $headers
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/alerts/1" -Headers $headers | ConvertTo-Json -Depth 6
```

or with curl:

```
curl -s -X POST http://localhost:8000/api/v1/auth/login -d "username=admin&password=<password>"
curl -s "http://localhost:8000/api/v1/alerts?page_size=5" -H "Authorization: Bearer <access_token>"
curl -s "http://localhost:8000/api/v1/alerts/1" -H "Authorization: Bearer <access_token>"
```

`GET /api/v1/alerts` returns the newest alerts first. Query parameters: `page`, `page_size`,
`attack_type`, `source` (`xgboost`, `isolation_forest`, `snort`), `status`.
`GET /api/v1/alerts/{id}` returns one alert with its `top_features`.

The same data in the database and on the stream:

```
docker compose exec postgres psql -U sentinel -d sentinelai -c "SELECT alert_id, source, attack_type, model_confidence, status, created_at FROM alerts ORDER BY alert_id DESC LIMIT 10;"
docker compose exec redis redis-cli XLEN alerts
```

## Stopping

Stop the agent and the API with Ctrl+C (Ctrl+Break on Windows if Ctrl+C does not stop the agent),
then `docker compose down`.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `ModuleNotFoundError: No module named 'sqlalchemy'` (or another project package) | the command ran with a different Python installation; activate `.venv` in that terminal and start the tool as `python -m uvicorn ...` or `python -m agents.run ...` |
| `docker compose up` fails with `port is already allocated` | another container or service already uses port 5432 or 6379; stop it first, otherwise the agent and the replay talk to that other Redis |
| agent logs `no xgboost model found` | train and register the models (step 0), or set `MODELS_DIR` |
| agent logs `tables flows / alerts not available` | the database is empty: run `python ml/registry.py register ...` or the migrations |
| replay finishes but the agent shows no flows | the agent was started after the replay; start it first and replay again |
| no alerts for a benign part of a file | expected; replay attack rows with `--label-filter` |
| `GET /api/v1/alerts` returns 401 | log in first and send the token (step 3) |

## Verification runs

### 2026-11-21: false-positive check

Models: `xgb-2026.11.1` (XGBoost, classes `benign` and `brute_force`) and `iso-2026.11.1`
(Isolation Forest, threshold 0.6280), both active in `model_versions`. Dataset file:
`ml/data/cse-cic-ids2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`.
The backend, the detection agent, PostgreSQL and Redis were running as in steps 1 to 3.

Commands, from the repository root with the environment activated:

```
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv --label-filter Benign --limit 2000 --sensor-id replay-benign
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv --label-filter "SSH-Bruteforce" --limit 2000 --sensor-id replay-ssh
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv --sample 2000 --seed 42 --sensor-id replay-mixed
```

Each run was counted after the agent had consumed every flow
(`docker compose exec redis redis-cli XINFO GROUPS flows` shows `pending 0` and `lag 0`). The alerts
of one run:

```
docker compose exec postgres psql -U sentinel -d sentinelai -c "SELECT a.source, a.attack_type, count(*), min(a.model_confidence), max(a.model_confidence) FROM alerts a JOIN flows f ON f.flow_id = a.flow_id WHERE f.sensor_id = 'replay-benign' GROUP BY 1, 2;"
```

Before the runs the `alerts` table held 1906 rows (1905 `brute_force` from `xgboost`, 1 `anomaly`
from `isolation_forest`); afterwards 4616 (4602 and 14). `GET /api/v1/alerts` returned the same
totals both times.

**1. Benign run** - 2000 flows, all with the dataset label `Benign`.

| Source | attack_type | Alerts | Share of the flows | Confidence | What the alerts have in common |
|---|---|---|---|---|---|
| xgboost | brute_force | 2 | 0.10% | 1.0000 | both flows go to port 22 with `Fwd Seg Size Min` = 32; top features `Fwd Seg Size Min` (+4.895), `Dst Port` (+1.048) |
| isolation_forest | anomaly | 5 | 0.25% | 0.6702 - 0.6928 | four flows to port 443, one to port 9984; `Subflow Fwd Pkts` is in the top 5 of all five, `Pkt Size Avg`, `Tot Fwd Pkts` and `TotLen Fwd Pkts` of four |
| any alert | | 7 | 0.35% | | 1993 flows raised no alert |

**2. SSH-Bruteforce run** - 2000 flows, all with the dataset label `SSH-Bruteforce`, all to port 22
with `Fwd Seg Size Min` = 32.

| Source | attack_type | Alerts | Share detected | Confidence |
|---|---|---|---|---|
| xgboost | brute_force | 2000 | 100.00% | 0.9999 - 1.0000 |
| isolation_forest | anomaly | 0 | 0.00% | - |

SHAP features of the 2000 XGBoost alerts:

| Feature | Alerts with the feature in the top 5 | Mean contribution |
|---|---|---|
| Fwd Seg Size Min | 2000 (ranked first in all of them) | 4.9046 |
| Dst Port | 2000 (ranked second in all of them) | 1.1119 |
| Flow IAT Min | 2000 | 0.2144 |
| Init Fwd Win Byts | 2000 | 0.1334 |
| Bwd Pkts/s | 747 | 0.1015 |

**3. Mixed run** - 2000 rows drawn at random from the whole file (seed 42): 1305 `Benign`,
357 `FTP-BruteForce`, 338 `SSH-Bruteforce`.

The replayed FlowRecord carries no label. The ground truth of a flow is the `Label` of the CSV row
it was built from, matched by the sequence number at the end of its `flow_id`; all 2000 messages on
the stream were checked against the rows of the sample before the labels were used. A flow counts
as positive when its label is not `Benign`.

| Alerts counted | TP | FP | FN | TN | Precision | Recall | False-positive rate |
|---|---|---|---|---|---|---|---|
| xgboost | 695 | 0 | 0 | 1305 | 1.0000 | 1.0000 | 0.0000 |
| isolation_forest | 0 | 8 | 695 | 1297 | 0.0000 | 0.0000 | 0.0061 |
| any alert | 695 | 8 | 0 | 1297 | 0.9886 | 1.0000 | 0.0061 |

XGBoost flagged all 357 `FTP-BruteForce` and all 338 `SSH-Bruteforce` flows with confidence 1.0000.
The 8 Isolation Forest alerts are benign flows to port 443 (confidence 0.6280 - 0.7241).

**These runs are not an independent test.** The rows come from the file the models were trained
on. Rows whose feature vector is identical to a row of `train.parquet`: 520 of 2000 in the benign
run, 907 of 2000 in the SSH run and 1651 of 2000 in the mixed run.
