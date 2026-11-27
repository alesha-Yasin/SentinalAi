# ThreatDetectionAgent

Module 2 - scores each FlowRecord with the active XGBoost + Isolation Forest models and publishes Alerts (FR-06..FR-10).

Input stream: `flows`  
Output stream: `alerts`

## Models

On start the agent loads one model per type:

1. the row of `model_versions` with `is_active = true` for `xgboost` and for `isolation_forest`
   (written by `python ml/registry.py register --model ml/models/<v> --activate`);
2. if there is none, or the database cannot be read, the newest folder in `ml/models/` that holds
   `model.ubj` (XGBoost) or `model.joblib` (Isolation Forest).

`MODELS_DIR` in `.env` points the agent at another folder (for example inside a container).

## Decision rules

The feature vector is built from `message["features"]` in the order of the model's
`features.json`; a missing or non-numeric feature is 0. Features of the FlowRecord that are not in
`features.json` are ignored, which is how the shortcut features left out at training time
(`ml/README.md`) stay out of the scoring.

| Source | Condition | Alert |
|---|---|---|
| `xgboost` | predicted class is not `benign` and its probability is at least the alert threshold of that class | `attack_type` = class, `model_confidence` = probability |
| `isolation_forest` | XGBoost raised no alert for the flow and the anomaly score is above `threshold.json` | `attack_type` = `anomaly`, `model_confidence` = anomaly score (0..1), capped at 0.69 |
| `snort` | one alert per entry of `snort_alerts` | `model_confidence` = 1.0, `snort` = `{sid, msg, priority}` |

The alert threshold of a class comes from `thresholds.json` in the folder of the XGBoost model
(`{"thresholds": {"dos": 0.95, ...}}`, written by `ml/train_xgboost.py`, see `ml/README.md`). A
class that is not listed there alerts at 0.5, and so does every class of a model without that file
or with a file that cannot be read. The thresholds in use are logged when the model is loaded. A
flow whose most likely class is an attack class but below its threshold raises no XGBoost alert;
it is passed to the Isolation Forest like a flow taken for benign.

The cap keeps anomaly alerts below the 0.70 at which the response policy acts without approval:
on the evaluation data the Isolation Forest flagged benign flows only (`docs/evaluation.md`), so
an anomaly alert on its own is `ALERT_ONLY`.

`top_features` holds the 5 largest SHAP contributions (TreeExplainer) towards the predicted class
for XGBoost alerts, and towards "anomalous" for Isolation Forest alerts. Snort alerts carry none.
The `attack_type` of a Snort alert comes from the rule classification; when that is not mapped,
it is the class XGBoost flagged for the flow, otherwise `anomaly`.

## Storage

A flagged flow is stored once in `flows` and each of its alerts in `alerts`; then the alerts are
published to the `alerts` stream. Benign flows are not stored: the agent counts them and logs
`flows / benign / alerts / bad_messages` every 1000 flows. A message that is not a usable
FlowRecord is logged and skipped.

## Files

| File | Purpose |
|---|---|
| `main.py` | the agent: consume, score, store, publish |
| `detector.py` | decision rules, builds the Alert messages |
| `features.py` | feature vector from a FlowRecord |
| `models.py` | finds and loads the models and their alert thresholds, SHAP explanations |
| `store.py` | writes `flows` and `alerts` |
