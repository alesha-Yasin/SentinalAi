# ML pipeline

Module 2 detection models: an XGBoost classifier for the known attack classes and an Isolation
Forest for anomalies. Both are trained on CICFlowMeter flow features and loaded by the Threat
Detection Agent (`agents/agents/threat_detection/`).

## Setup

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

Run every command below with the environment activated.

Put the CSE-CIC-IDS2018 CSV files in `ml/data/cse-cic-ids2018/` (see `docs/datasets.md`).

## Commands

Run from the repository root:

```
docker compose up -d postgres redis
python ml/prepare_dataset.py
python ml/train_xgboost.py --version xgb-2026.11.1
python ml/train_isoforest.py --version iso-2026.11.1
python ml/registry.py register --model ml/models/xgb-2026.11.1 --activate
python ml/registry.py register --model ml/models/iso-2026.11.1 --activate
python -m agents.run threat_detection        (from the agents/ folder, in a second terminal)
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/<file>.csv --limit 2000
```

Evaluation reports (optional, any time after training):

```
python ml/evaluate.py --model ml/models/xgb-2026.11.1
python ml/evaluate.py --model ml/models/iso-2026.11.1
```

The full demo, including the backend and how to list the alerts, is in `scripts/demo_detect.md`.

## What each step does

| Script | Reads | Writes |
|---|---|---|
| `prepare_dataset.py [--dataset cse-cic-ids2018] [--files <pattern> ...] [--exclude-files <pattern> ...] [--exclude-class <class>] [--max-per-class 200000] [--split random] [--keep-shortcuts] [--keep-ddos] [--keep-slowhttptest] [--keep-infiltration] [--pooled-benign] [--drop-conflicts] [--as-dataset]` | the CSV files in `ml/data/<dataset>/` that match `--files` (default: all) | `ml/data/processed/train.parquet`, `test.parquet`, `feature_list.json` |
| `train_xgboost.py --version <v> [--validation-size 0.125]` | the processed split | `ml/models/<v>/model.ubj`, `features.json`, `label_map.json`, `thresholds.json`, `metrics.json` |
| `train_isoforest.py --version <v>` | the benign rows of the processed split | `ml/models/<v>/model.joblib`, `threshold.json`, `features.json`, `metrics.json` |
| `evaluate.py --model ml/models/<v> [--csv <file> [--anomaly-model ml/models/<iso>]]` | the model folder and `test.parquet`, or the CSV file | `ml/models/<v>/evaluation.md`, or `evaluation-<file>.md` |
| `registry.py register --model ml/models/<v> [--activate]` | the model folder | a row in `model_versions` |

### prepare_dataset.py

* Never loads a file whole: every file is read in chunks of 200,000 rows and the row cap per
  class is applied while reading, so the memory used does not grow with the size of a file (the
  20-02-2018 file is 4 GB). `--files` takes one or more patterns and limits the run to the files
  that match one of them, for example `--files "Thursday-15-02*"` to prepare one capture day.
  `--exclude-files` leaves the files that match one of its patterns out (train without one day)
  and `--exclude-class <class>` leaves every row of an attack class out (train as if that attack
  did not exist).
* Drops header rows repeated inside a file and the identifier / leakage columns `Flow ID`,
  `Src IP`, `Src Port`, `Dst IP`, `Timestamp`; they are not parsed at all. `Protocol` stays as a
  numeric feature.
* Leaves out six shortcut features by default: `Dst Port`, `Fwd Seg Size Min`, `Init Fwd Win Byts`,
  `Init Bwd Win Byts`, `Fwd Header Len`, `Bwd Header Len` (the constant `EXCLUDED_FEATURES`). In the
  dataset they separate attack from benign traffic through how the capture was set up, not through
  what a flow does, and a model trained with them learns the capture: see "Known limitation:
  shortcut features" in `docs/evaluation.md`. `--keep-shortcuts` keeps all 78 features.
* `Infinity`, `NaN` and text in a numeric column become 0. The detection agent uses the same
  value for a feature that is missing from a FlowRecord.
* Maps the dataset labels to the `attack_type` enum; rows with any other label are logged and dropped.
  The table shows the classes of the dataset. The class configuration below changes three of them
  for training.

  | Dataset label | attack_type |
  |---|---|
  | Benign | benign |
  | DoS attacks-* | dos |
  | DDOS attack-*, DDoS attacks-* | ddos |
  | FTP-BruteForce, SSH-Bruteforce | brute_force |
  | Brute Force -Web, Brute Force -XSS, SQL Injection | web_attack |
  | Bot | botnet |
  | Infilteration | infiltration |

* Keeps at most `--max-per-class` rows per class (uniform sample, `0` = keep all). A class with
  fewer than 5,000 rows is always kept whole, whatever the cap. The cap is per class, not per
  dataset label or per file: an attack class that occurs on several days shares one cap between
  them. The benign class is sampled per file (item d below).
* **Class configuration.** Five settings, written down as constants at the top of
  `prepare_dataset.py` (`CLASS CONFIGURATION`). Each answers a problem that was measured in the
  dataset (`docs/evaluation.md`, "Dataset problems found"). Settings a to d are on by default and
  each has a flag that turns it off. Setting e is off by default: it was measured to do harm
  (`docs/evaluation.md`, "Final 7th-semester model (cleaned classes)"), and `--drop-conflicts`
  turns it on.

  | | Setting | Flag |
  |---|---|---|
  | a | `ddos` is merged into `dos`: one class for DoS and DDoS flows. The features of one flow do not show whether one source or many attack a target. `ddos` stays in the alert format for the incident level. | `--keep-ddos` |
  | b | The label `DoS attacks-SlowHTTPTest` is left out: its rows are the same traffic as `FTP-BruteForce`. | `--keep-slowhttptest` |
  | c | The class `infiltration` is left out: its rows share their feature vectors with benign rows. | `--keep-infiltration` |
  | d | Benign rows are sampled per file: every capture day gives the same number, `--max-per-class` divided by the number of files. | `--pooled-benign` |
  | e | A training row whose feature vector also occurs under another class is marked in the column `conflicting_class` of `train.parquet`. `train_xgboost.py` does not fit the model on marked rows. No row is removed from the files, and the test rows are not marked. **Off by default.** | `--drop-conflicts` turns it on (`--keep-conflicts`, the default, is still accepted) |

  The default (a to d) is the preparation of the active models `xgb-2026.11.6b` and
  `iso-2026.11.6b`. `--as-dataset` turns all five off: the classes of the dataset and one benign
  sample over all files, as used up to `xgb-2026.11.5`. `feature_list.json` records the configuration
  (`merged_classes`, `excluded_labels`, `excluded_classes`, `benign_sampling`, `drop_conflicts`,
  `conflicting_training_rows`), and `train_xgboost.py` copies it into `metrics.json` of the model,
  where `evaluate.py` reads it. The console output lists the rows left out per label and the
  marked training rows per label.
* Splits the kept rows into train and test with `--split`; a run on the same files gives the same
  split.

  | `--split` | Training rows | Test rows |
  |---|---|---|
  | `random` (default) | stratified by dataset label, shuffled, 80% | 20% of every dataset label |
  | `random-per-class` | stratified by class only, shuffled, 80% | 20% |
  | `time` | the first 80% of the rows in file order | the last 20% |
  | `time-per-label` | the first 80% of the rows of every dataset label, in file order | the last 20% of every dataset label |

  `random` puts every label of the dataset in both parts, also one with a few dozen rows.
  `random-per-class` is the split that was used up to `xgb-2026.11.3`; it is kept so that those
  splits can be reproduced. The two ordered splits follow the order of the rows in the files (files in name order). They
  are a time split only as far as the files are in time order, and with a single capture day the
  test rows still come from the same day as the training rows.
* Writes the features and `attack_type` of every row, plus its original label as `dataset_label`.
  `feature_list.json` holds `features`, `excluded_features`, `split`, `dataset`, `files` and
  `excluded_classes`.
* Prints the rows found per dataset label and the class counts of the split.
* The environment variable `SENTINELAI_PROCESSED_DIR` points all scripts at another folder than
  `ml/data/processed`, so that two preparations can run at the same time.

### train_xgboost.py

`XGBClassifier` with `multi:softprob`, `tree_method=hist`, 300 trees, depth 8, learning rate 0.1.
`label_map.json` holds the label encoding (`attack_type` -> class index). `metrics.json` holds
accuracy, macro F1, precision / recall / F1 per class, the benign false-positive rate (benign rows
predicted as any attack class) and the confusion matrix, all measured on `test.parquet`, together
with the split and the excluded features of the processed data.

**Alert thresholds.** The detection agent raises an alert when the most likely class of a flow is
an attack class and its probability is at least the threshold of that class. The script chooses
these thresholds:

* 12.5% of `train.parquet` is held out as a validation split, stratified by dataset label
  (`--validation-size`). The model is fitted on the other 87.5% and never sees these rows.
* On the validation rows the threshold of every attack class is chosen so that at most 0.5% of the
  benign rows raise an alert (`BENIGN_ALERT_BUDGET` in `mlcommon.py`). A threshold is never below
  0.5. Of all combinations that keep the benign alerts within the budget the script takes the one
  that silences the smallest share of the attack rows; the share is taken per class and summed, so
  a class with few rows weighs as much as a class with many. The search is exact, not a heuristic.
* `thresholds.json` holds the result, for example `{"thresholds": {"dos": 0.9526, ...}}`. The agent
  reads it when it loads the model. A model folder without the file, and a class that is not
  listed in it, alert at 0.5.
* `metrics.json` holds, under `operating_point`, the recall per class and the benign alert rate at
  0.5 and at the chosen thresholds, on the validation rows and on `test.parquet`. The thresholds
  are chosen on the validation rows only; the figures on `test.parquet` are the ones to quote.

`--validation-size 0` fits the model on all of `train.parquet` and writes no `thresholds.json`.
This is how the models up to `xgb-2026.11.4` were trained.

Training rows that `prepare_dataset.py` marked as conflicting (class configuration, item e, only
with `--drop-conflicts`) are left out of the fitting. They stay in the validation split, which is taken from `train.parquet`
before they are left out. The script prints how many rows it left out per dataset label and
records the counts in `metrics.json`.

### train_isoforest.py

`IsolationForest` (200 trees, contamination 0.01) fitted on the benign training rows only. The
anomaly score is `-score_samples` (0..1, higher is more anomalous). `threshold.json` holds the
score that 1% of the benign test rows exceed. `metrics.json` holds the share of each class that
is flagged as an anomaly. The detection agent caps the confidence of anomaly alerts at 0.69, so
that they are `ALERT_ONLY` in the response policy (`docs/evaluation.md`).

### evaluate.py

Re-computes the metrics on `test.parquet` and writes `evaluation.md` into the model folder. The
processed split on disk must be the one the model was trained on (same features, same split).

A row counts as alerted by the rule of the agent: with the thresholds of `thresholds.json` when the
model has that file, at 0.5 otherwise. For a model with thresholds the report has a section
"Operating point" with the recall per class and the benign alert rate at 0.5 and at the thresholds,
and the tables per dataset label show both. The table per class and the confusion matrix use the
most likely class of a row, without any threshold.

For an XGBoost model the report also shows what the trees rely on:

* per feature the share of the total gain, the number of splits and the number of distinct split
  thresholds (most of the gain through one threshold means the model is a single rule);
* a shuffle test: each of the five features with the most gain is shuffled between the test rows
  in turn, and the change in recall and false-positive rate of the alert rule is reported;
* a shortcut check per attack class: the gain of the trees of that class per feature, and the
  share of its rows that still raise an alert when its most important feature is shuffled. A class
  is marked as a single rule when one feature carries at least 0.50 of its gain through at most
  two distinct thresholds;
* per dataset label, the rows given their own class (the recall of the label), the rows that
  raise an alert and the rows that raise an alert for their own class, as counts and as shares.
  Precision is per class only: a prediction names a class, not a dataset label.

Both kinds of report end with the test rows that are identical to a training row, per dataset
label. The dataset holds many flows with exactly the same features, and the higher this share, the
less the other figures say about traffic the model has not seen. When training rows were marked as
conflicting, they do not count as training rows here, and two more columns give the test rows that
are a copy of a marked row: the classifier was fitted on no row with their feature vector.

`--csv <file>` scores every labelled row of a raw CSV instead of `test.parquet` and writes
`evaluation-<file>.md`: the rows alerted per dataset label and, for XGBoost, the rows alerted with
the right class and the class each row was taken for. The file is read in chunks. The class of a label is the class the model was
trained with (`dos` for a DDoS label when the classes were merged); a label that was left out of
training is marked as such and has no "right class". Use it for a
capture day the model was not trained on. For `Benign` the share alerted is
the false-positive rate on that day. With `--anomaly-model <Isolation Forest folder>` the same rows
are also scored by that model, and the report adds the rows it flags and the rows reported by
either model. Together with `--exclude-class` this measures what happens with an attack the
classifier has never seen.

```
python ml/prepare_dataset.py --files "Wednesday-14-02*"
python ml/train_xgboost.py --version <v>
python ml/evaluate.py --model ml/models/<v> --csv ml/data/cse-cic-ids2018/Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv
```

### registry.py

Inserts or updates the `model_versions` row for the model (`model_type`, `version`, `file_path`,
`metrics`, `is_active`). `--activate` makes it the active model of its type and deactivates the
previous one. If the database has no tables yet, they are created from `backend/app/db/models.py`.

## Tests

```
cd ml && python -m pytest -q
```

Datasets and models are git-ignored (`ml/data/`, `ml/models/*`) and must not be committed.
