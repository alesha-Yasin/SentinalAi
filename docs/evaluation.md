# Evaluation plan

| Metric | How measured | Snort-only | Wazuh + Suricata | SentinelAI |
|---|---|---|---|---|
| Precision / Recall / F1 (per class) | `ml/evaluate.py` on the held-out test split | | | |
| False-positive rate | benign flows flagged / benign flows | | | |
| Detection latency | flow end -> alert timestamp | | | |
| Response time | alert -> action executed | | | |
| Explanation latency | incident -> explanation stored | | | |
| Throughput | flows scored per second on the sensor VM | | | |

Values are filled in only from measured runs; the table is intentionally empty until then.

## Known limitation: shortcut features

Recorded on 2026-11-22. Every number below was measured; nothing is estimated. The only data
available so far is one capture day of CSE-CIC-IDS2018,
`Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv` (667,626 `Benign`, 193,360 `FTP-BruteForce`
and 187,589 `SSH-Bruteforce` rows), so the classifier has two classes, `benign` and `brute_force`.

### What was found

The first classifier, `xgb-2026.11.1`, was trained on all 78 features. On the test split (80,000
rows) it scored accuracy, precision and recall of 1.0000. It had not learned brute-force behaviour.
It had learned two properties of how this day was captured:

| Feature | Share of total gain | Splits | Distinct thresholds | The rule |
|---|---|---|---|---|
| Fwd Seg Size Min | 0.9910 | 198 | 1 | `Fwd Seg Size Min` >= 32 |
| Dst Port | 0.0077 | 206 | 1 | `Dst Port` < 23 |
| Flow Duration | 0.0012 | 114 | 2 | |

The trees split on 16 of the 78 features. In the test split `Fwd Seg Size Min` is 40 or 32 for
every attack row (20,258 and 19,742 rows) and 20, 8 or 0 for 39,768 of the 40,000 benign rows.
`Dst Port` is 21 or 22 for every attack row and for 28 of the benign rows. The first describes the
TCP stack of the attacker machines, the second the two services that were attacked on that day.

### The tests that showed it

**Shuffle test** (`python ml/evaluate.py --model ml/models/xgb-2026.11.1`): one feature at a time is
shuffled between the test rows. `Attack rows alerted` is the recall of the agent's alert rule,
`benign rows alerted` its false-positive rate.

| Shuffled feature | Accuracy | Attack rows alerted | Benign rows alerted |
|---|---|---|---|
| none | 1.0000 | 1.0000 | 0.0000 |
| Fwd Seg Size Min | 0.7493 | 0.5001 | 0.0014 |
| Dst Port | 0.7527 | 0.5066 | 0.0013 |
| Flow Duration | 0.9977 | 0.9959 | 0.0006 |
| Flow IAT Min | 1.0000 | 1.0000 | 0.0000 |
| Flow IAT Mean | 1.0000 | 1.0000 | 0.0000 |

**Port analysis** (2026-11-21): the same feature is set to one value in every test row.

| Change to the test rows | Attack rows alerted | Benign rows alerted |
|---|---|---|
| none | 1.0000 | 0.0000 |
| `Dst Port` = 0 | 1.0000 | 0.0023 |
| `Dst Port` = 21 or 22 | 1.0000 | 0.0023 |
| `Dst Port` = 23, 25, 53, 80, 443, 445, 3389, 8080 or 50000 | 0.0000 | 0.0000 |
| `Fwd Seg Size Min` = 0 or 20 | 0.0000 | 0.0000 |
| `Fwd Seg Size Min` = 32 or 40 | 1.0000 | 0.0029 |

Setting `Dst Port` to 0 changes nothing for the attacks (accuracy 0.9989, 92 benign rows become
false positives) because 0 lies on the same side of the only threshold, 23, as ports 21 and 22. Any
port from 23 upwards switches detection off completely. The model was the conjunction of the two
rules: a brute-force attack against a service on another port would not be detected, and a normal
connection to port 21 or 22 from a host with a 32-byte TCP header is reported with confidence 1.0.

**Live replay** (2026-11-21, `scripts/demo_detect.md`, "Verification runs"): of 2000 replayed
`Benign` flows, 2 raised an XGBoost `brute_force` alert with confidence 1.0000. Both go to port 22
and have `Fwd Seg Size Min` = 32. All 2000 replayed `SSH-Bruteforce` flows were detected, with
`Fwd Seg Size Min` ranked first and `Dst Port` second in the SHAP features of every alert.

### What was changed

* `ml/prepare_dataset.py` leaves six features out by default: `Dst Port`, `Fwd Seg Size Min`,
  `Init Fwd Win Byts`, `Init Bwd Win Byts`, `Fwd Header Len`, `Bwd Header Len`
  (`EXCLUDED_FEATURES`; `--keep-shortcuts` keeps them). `feature_list.json` records the list. The
  detection agent builds its vectors from the `features.json` of the model, so it ignores these
  features in a FlowRecord without any change.
* `ml/evaluate.py` reports, for every XGBoost model, the gain, the number of splits and the number
  of distinct thresholds per feature, a shuffle test of the five features with the most gain, and
  the share of rows alerted per dataset label.
* `ml/prepare_dataset.py --split` offers two ordered splits besides the random one (see below).
* New models were trained on the 72 remaining features: `xgb-2026.11.2` and `iso-2026.11.2`.
* The detection agent caps the confidence of Isolation Forest alerts at 0.69 (see below).

### Before and after

Both models are evaluated on the same 80,000 test rows (random split; 40,000 `Benign`, 20,256
`FTP-BruteForce`, 19,744 `SSH-Bruteforce`).

| | `xgb-2026.11.1` (78 features) | `xgb-2026.11.2` (72 features) |
|---|---|---|
| Accuracy | 1.0000 | 0.9961 |
| benign: precision / recall / F1 | 1.0000 / 1.0000 / 1.0000 | 0.9960 / 0.9962 / 0.9961 |
| brute_force: precision / recall / F1 | 1.0000 / 1.0000 / 1.0000 | 0.9962 / 0.9960 / 0.9961 |
| Benign false-positive rate | 0.0000 (0 of 40,000) | 0.0038 (152 of 40,000) |
| Recall on `FTP-BruteForce` | 1.0000 (20,256 of 20,256) | 1.0000 (20,256 of 20,256) |
| Recall on `SSH-Bruteforce` | 1.0000 (19,744 of 19,744) | 0.9919 (19,584 of 19,744) |
| Features the trees split on | 16 of 78 | 36 of 72 |
| Feature with the most gain | Fwd Seg Size Min: 0.9910, 1 threshold | Bwd Pkts/s: 0.5803, 28 thresholds |

Confusion matrix of `xgb-2026.11.2`: 39,848 benign rows predicted benign and 152 predicted
brute_force; 39,840 brute_force rows predicted brute_force and 160 predicted benign.

Features of `xgb-2026.11.2` by gain:

| Feature | Share of total gain | Splits | Distinct thresholds |
|---|---|---|---|
| Bwd Pkts/s | 0.5803 | 891 | 28 |
| Fwd Act Data Pkts | 0.3697 | 140 | 3 |
| Flow Duration | 0.0175 | 3020 | 61 |
| PSH Flag Cnt | 0.0108 | 688 | 1 |
| ACK Flag Cnt | 0.0089 | 255 | 1 |
| Flow IAT Max | 0.0072 | 608 | 41 |
| Flow IAT Min | 0.0024 | 992 | 38 |
| TotLen Fwd Pkts | 0.0009 | 218 | 5 |
| URG Flag Cnt | 0.0007 | 571 | 1 |
| Fwd IAT Min | 0.0004 | 499 | 41 |

Shuffle test of `xgb-2026.11.2`:

| Shuffled feature | Accuracy | Attack rows alerted | Change | Benign rows alerted | Change |
|---|---|---|---|---|---|
| none | 0.9961 | 0.9960 | | 0.0038 | |
| Bwd Pkts/s | 0.7639 | 0.5637 | -0.4323 | 0.0360 | +0.0322 |
| Fwd Act Data Pkts | 0.8910 | 0.7926 | -0.2034 | 0.0107 | +0.0069 |
| Flow Duration | 0.9946 | 0.9915 | -0.0045 | 0.0022 | -0.0016 |
| PSH Flag Cnt | 0.9854 | 0.9920 | -0.0040 | 0.0212 | +0.0174 |
| ACK Flag Cnt | 0.9888 | 0.9861 | -0.0099 | 0.0086 | +0.0048 |

### What the new model relies on

The new model is not a single rule any more: its most important feature is split at 28 different
values. It is still narrow. Two features carry 0.9500 of the gain, and shuffling `Bwd Pkts/s`
alone takes the recall from 0.9960 to 0.5637. What these two features pick up in this capture:

| Dataset label (test rows) | Packets forward / backward | `Fwd Act Data Pkts` | `Bwd Pkts/s` (median) | Distinct feature vectors |
|---|---|---|---|---|
| FTP-BruteForce (20,256) | 1 / 1 in all 20,256 rows | 0 in all rows | 500,000 | 44 |
| SSH-Bruteforce (19,744) | 1 / 1 in 9,852 rows | 0 in 9,884 rows, 16 in 9,859 rows | 11,947.1 | 9,914 |
| Benign (40,000) | 1 / 1 in 11,578 rows | 0 in 20,587 rows | 4.2 | 33,468 |

Every `FTP-BruteForce` row of this capture is one packet in each direction with no payload and a
median duration of 2 microseconds: a connection attempt that is answered at once, not a login
exchange. The model recognises such a flow by its packet rate. Half of the `SSH-Bruteforce` rows
look the same; the other half are sessions with exactly 16 forward packets that carry data. These
are properties of the attack tool and of the target of this one day. Whether they hold for other
tools, other targets or another network cannot be shown with the data available.

### Random split and ordered splits

The rows of the file are only partly in time order: 72.37% of consecutive rows have a
non-decreasing timestamp, and the `Timestamp` column is a 12-hour clock without AM / PM, so the
true order cannot be rebuilt from the file. `--split time` and `--split time-per-label` therefore
follow file order. All attack rows lie in the first 383,187 of the 1,048,575 rows. The last 20% of
the file is `Benign` only, so a single cut (`time`) leaves no attack row in the test part and can
only measure the false-positive rate. `time-per-label` makes the cut inside each dataset label.

All three models use the 72 features. This is still one capture day in every case.

| Split | Model | Train rows | Test rows | Accuracy | brute_force precision / recall | Benign false-positive rate | Recall FTP / SSH | Test rows identical to a training row |
|---|---|---|---|---|---|---|---|---|
| random | `xgb-2026.11.2` | 320,000 | 80,000 | 0.9961 | 0.9962 / 0.9960 | 0.0038 (152 of 40,000) | 1.0000 / 0.9919 | 39,330 (0.4916) |
| time-per-label | `xgb-2026.11.2-tpl` | 319,990 | 80,010 | 0.9960 | 0.9975 / 0.9945 | 0.0025 (101 of 40,060) | 0.9999 / 0.9890 | 43,513 (0.5438) |
| time | `xgb-2026.11.2-time` | 337,153 | 62,847 (benign only) | - | no attack rows | 0.0045 (281 of 62,847) | no attack rows | 14,912 (0.2373) |

The ordered split gives almost the same figures as the random one, and the last column shows why
neither is an independent test: about half of the test rows are exact copies of a training row.
With the random split that is 20,255 of the 20,256 `FTP-BruteForce` test rows, 9,867 of the 19,744
`SSH-Bruteforce` rows and 9,208 of the 40,000 `Benign` rows. The recall on `FTP-BruteForce` is
therefore a measure of memorisation. A meaningful test needs a different capture day or the lab
testbed.

### Isolation Forest

| | `iso-2026.11.1` (78 features) | `iso-2026.11.2` (72 features) |
|---|---|---|
| Anomaly score threshold | 0.6280 | 0.6272 |
| `Benign` rows flagged | 0.0100 (400 of 40,000) | 0.0100 (400 of 40,000) |
| `FTP-BruteForce` rows flagged | 0 of 20,256 | 0 of 20,256 |
| `SSH-Bruteforce` rows flagged | 0 of 19,744 | 0 of 19,744 |

The threshold is chosen so that 1% of the benign test rows are flagged, which fixes the first row.
The Isolation Forest flags no attack row with either feature set: on this data its alerts are
false positives only. It is kept as the path for traffic the classifier has no class for, but the
detection agent caps the `model_confidence` of its alerts at 0.69. In the response policy a
confidence below 0.70 is `ALERT_ONLY`, so an anomaly alert on its own cannot throttle or block.

### How to reproduce

The processed split on disk must match the model that is evaluated (feature set and split).

```
python ml/prepare_dataset.py --files "Wednesday-14-02*" --split random-per-class --keep-shortcuts --as-dataset
python ml/evaluate.py --model ml/models/xgb-2026.11.1
python ml/evaluate.py --model ml/models/iso-2026.11.1

python ml/prepare_dataset.py --files "Wednesday-14-02*" --split time --as-dataset
python ml/train_xgboost.py --version xgb-2026.11.2-time --validation-size 0
python ml/prepare_dataset.py --files "Wednesday-14-02*" --split time-per-label --as-dataset
python ml/train_xgboost.py --version xgb-2026.11.2-tpl --validation-size 0

python ml/prepare_dataset.py --files "Wednesday-14-02*" --split random-per-class --as-dataset
python ml/train_xgboost.py --version xgb-2026.11.2 --validation-size 0
python ml/train_isoforest.py --version iso-2026.11.2
python ml/evaluate.py --model ml/models/xgb-2026.11.2
python ml/evaluate.py --model ml/models/iso-2026.11.2
```

`evaluate.py` writes the tables above into `evaluation.md` in the model folder. `--files` limits
the preparation to the 14-02-2018 file, which was the only one in the folder when these models were
trained. Up to `xgb-2026.11.3` the random split was stratified by class only; that split is now
`--split random-per-class`. The port analysis was done by hand on the same test split; the count
of identical rows is now part of the report of `evaluate.py`. `--validation-size 0` fits the model
on all of `train.parquet`, as `train_xgboost.py` did before it chose alert thresholds.

## Second capture day: 15-02-2018

Recorded on 2026-11-22. Every number below was measured; nothing is estimated. A second day of
CSE-CIC-IDS2018, `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv`, was added to the 14-02-2018
file. It holds 996,077 `Benign`, 41,508 `DoS attacks-GoldenEye` and 10,990 `DoS attacks-Slowloris`
rows, so the classifier now has three classes: `benign`, `dos` and `brute_force`. All models here
use the 72 features that remain after the shortcut features are left out.

### `xgb-2026.11.3`, trained on both days

Random split: 361,998 training rows, 90,500 test rows (40,000 `benign`, 10,500 `dos`, 40,000
`brute_force`). Accuracy 0.9958, macro F1 0.9964.

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9954 | 0.9951 | 0.9953 | 40,000 |
| dos | 0.9987 | 0.9974 | 0.9980 | 10,500 |
| brute_force | 0.9955 | 0.9961 | 0.9958 | 40,000 |

Benign false-positive rate: 0.0049 (196 of 40,000). Confusion matrix, rows true and columns
predicted:

| True / predicted | benign | dos | brute_force |
|---|---|---|---|
| benign | 39,804 | 14 | 182 |
| dos | 27 | 10,473 | 0 |
| brute_force | 156 | 0 | 39,844 |

Recall per dataset label, and the share of the test rows that are identical to a training row:

| Dataset label | Test rows | Alerted | Recall | Identical to a training row |
|---|---|---|---|---|
| DoS attacks-GoldenEye | 8,251 | 8,243 | 0.9990 | 65 (0.0079) |
| DoS attacks-Slowloris | 2,249 | 2,230 | 0.9916 | 294 (0.1307) |
| FTP-BruteForce | 20,268 | 20,268 | 1.0000 | 20,268 (1.0000) |
| SSH-Bruteforce | 19,732 | 19,576 | 0.9921 | 9,921 (0.5028) |
| Benign | 40,000 | 196 (false positives) | - | 9,606 (0.2402) |
| all | 90,500 | | | 40,154 (0.4437) |

The two DoS labels are detected although few of their test rows are copies of a training row
(0.0079 and 0.1307). For `FTP-BruteForce` every test row is such a copy, as before.

Features by gain (the trees split on 53 of the 72 features):

| Feature | Share of total gain | Splits | Distinct thresholds |
|---|---|---|---|
| Bwd Pkts/s | 0.2339 | 730 | 51 |
| Flow IAT Min | 0.1998 | 2629 | 103 |
| Flow IAT Mean | 0.1436 | 1459 | 101 |
| Fwd Act Data Pkts | 0.1310 | 142 | 5 |
| Pkt Len Max | 0.0772 | 283 | 33 |
| Tot Bwd Pkts | 0.0397 | 529 | 8 |
| Flow Byts/s | 0.0320 | 434 | 49 |
| Fwd IAT Max | 0.0119 | 640 | 50 |
| Fwd IAT Min | 0.0110 | 1235 | 118 |
| TotLen Fwd Pkts | 0.0104 | 609 | 38 |

Shuffle test:

| Shuffled feature | Accuracy | Attack rows alerted | Change | Benign rows alerted | Change |
|---|---|---|---|---|---|
| none | 0.9958 | 0.9964 | | 0.0049 | |
| Bwd Pkts/s | 0.8590 | 0.7563 | -0.2401 | 0.0112 | +0.0063 |
| Flow IAT Min | 0.9668 | 0.9548 | -0.0416 | 0.0181 | +0.0132 |
| Flow IAT Mean | 0.9918 | 0.9886 | -0.0078 | 0.0041 | -0.0008 |
| Fwd Act Data Pkts | 0.9956 | 0.9968 | +0.0005 | 0.0059 | +0.0010 |
| Pkt Len Max | 0.9931 | 0.9904 | -0.0060 | 0.0033 | -0.0016 |

The gain is spread wider than in `xgb-2026.11.2`, where two features carried 0.9500 of it: here the
largest share is 0.2339 and the first two features together carry 0.4337.

### Cross-day tests

A model trained on one day scores every row of the other day, which it has never seen
(`python ml/evaluate.py --model <model> --csv <file>`). The same-day figure is the false-positive
rate on the model's own test split.

| Model | Trained on | Same-day benign false-positive rate | Benign rows of the other day alerted | Attack rows of the other day alerted |
|---|---|---|---|---|
| `xgb-2026.11.2` | 14-02 (`benign`, `brute_force`) | 0.0038 (152 of 40,000) | 15-02: 0.0041 (4,092 of 996,077) | GoldenEye 0 of 41,508; Slowloris 0 of 10,990 |
| `xgb-2026.11.3-d15` | 15-02 (`benign`, `dos`) | 0.0004 (16 of 40,000) | 14-02: 0.0003 (195 of 667,626) | FTP-BruteForce 0 of 193,360; SSH-Bruteforce 0 of 187,589 |

`xgb-2026.11.3-d15` was trained only for this test (201,998 training rows; on its own test split:
accuracy 0.9991, `dos` precision 0.9985 and recall 0.9974).

Two things follow, and they point in different directions:

* The false-positive rate holds on a day the model has not seen: 0.0041 against 0.0038, and 0.0003
  against 0.0004. This is the first figure in this document that does not come from rows of the
  training day.
* A classifier raises no alert at all for an attack class it was not trained on. The model trained
  on brute force takes every DoS row of the other day for benign, and the model trained on DoS
  takes every brute-force row for benign. The classifier only recognises what it has been shown.

The cross-day test says nothing about recall on a known class, because the two days share no attack
class. That needs a second capture of the same kind of attack.

### Isolation Forest

`iso-2026.11.3` is trained on 160,000 benign rows of both days (threshold 0.6361).

| Dataset label | Test rows | Flagged | Share flagged |
|---|---|---|---|
| Benign | 40,000 | 394 | 0.0098 |
| DoS attacks-GoldenEye | 8,251 | 34 | 0.0041 |
| DoS attacks-Slowloris | 2,249 | 1,442 | 0.6412 |
| FTP-BruteForce | 20,268 | 0 | 0.0000 |
| SSH-Bruteforce | 19,732 | 0 | 0.0000 |

Cross-day: `iso-2026.11.2`, trained on benign rows of 14-02 only, scoring the whole 15-02 file.

| Dataset label | Rows | Flagged | Share flagged |
|---|---|---|---|
| Benign | 996,077 | 12,459 | 0.0125 |
| DoS attacks-GoldenEye | 41,508 | 665 | 0.0160 |
| DoS attacks-Slowloris | 10,990 | 7,091 | 0.6452 |

The Isolation Forest flags about two thirds of the Slowloris flows, whether or not it was trained
on benign traffic of that day, and it does so for a class that the classifier of 14-02 cannot see.
It flags almost no GoldenEye flow and no brute-force flow. On the unseen day it flags 0.0125 of the
benign rows, against the 0.0100 its threshold is set for. The cap on the confidence of its alerts
(0.69, `ALERT_ONLY`) is unchanged.

### `xgb-2026.11.2` and `xgb-2026.11.3` side by side

| | `xgb-2026.11.2` | `xgb-2026.11.3` |
|---|---|---|
| Trained on | 14-02 | 14-02 and 15-02 |
| Classes | benign, brute_force | benign, dos, brute_force |
| Training / test rows | 320,000 / 80,000 | 361,998 / 90,500 |
| Accuracy on its test split | 0.9961 | 0.9958 |
| Benign false-positive rate on its test split | 0.0038 (152 of 40,000) | 0.0049 (196 of 40,000) |
| Recall on `FTP-BruteForce` | 1.0000 (20,256 of 20,256) | 1.0000 (20,268 of 20,268) |
| Recall on `SSH-Bruteforce` | 0.9919 (19,584 of 19,744) | 0.9921 (19,576 of 19,732) |
| Recall on `DoS attacks-GoldenEye` | 0 of 41,508 (class not known) | 0.9990 (8,243 of 8,251) |
| Recall on `DoS attacks-Slowloris` | 0 of 10,990 (class not known) | 0.9916 (2,230 of 2,249) |
| Largest share of the gain in one feature | 0.5803 (Bwd Pkts/s) | 0.2339 (Bwd Pkts/s) |
| Features the trees split on | 36 of 72 | 53 of 72 |

The two test splits are not the same rows: the benign rows of `xgb-2026.11.3` come from both days.
The DoS figures of `xgb-2026.11.2` are from the whole 15-02 file.

### What is still missing

Every recall figure is measured on rows of the days the model was trained on, and 0.4437 of the
test rows of `xgb-2026.11.3` are copies of a training row. The only out-of-day results are the
false-positive rates above. Recall on a known attack class in a capture the model has not seen,
and on the lab testbed, has not been measured.

### How to reproduce

```
python ml/prepare_dataset.py --files "*-1[45]-02-2018*" --split random-per-class --as-dataset
python ml/train_xgboost.py --version xgb-2026.11.3 --validation-size 0
python ml/train_isoforest.py --version iso-2026.11.3
python ml/evaluate.py --model ml/models/xgb-2026.11.3
python ml/evaluate.py --model ml/models/iso-2026.11.3

python ml/evaluate.py --model ml/models/xgb-2026.11.2 --csv ml/data/cse-cic-ids2018/Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv
python ml/evaluate.py --model ml/models/iso-2026.11.2 --csv ml/data/cse-cic-ids2018/Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv

python ml/prepare_dataset.py --files "Thursday-15-02*" --split random-per-class --as-dataset
python ml/train_xgboost.py --version xgb-2026.11.3-d15 --validation-size 0
python ml/evaluate.py --model ml/models/xgb-2026.11.3-d15
python ml/evaluate.py --model ml/models/xgb-2026.11.3-d15 --csv ml/data/cse-cic-ids2018/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv
```

The first block must be run last, or repeated at the end, so that the processed split on disk is
the one of `xgb-2026.11.3`. `--csv` does not use the processed split. `--files` and
`--split random-per-class` reproduce the preparation of that time: two files in the folder, and a
random split stratified by class only. `--validation-size 0` fits the model on all of
`train.parquet`, as `train_xgboost.py` did then.

## Five capture days

Recorded on 2026-11-22. Every number below was measured; nothing is estimated. Five days of
CSE-CIC-IDS2018 are now used, each with its own kind of attack (`docs/datasets.md` has the files):

| Capture day | Attack class | Dataset labels |
|---|---|---|
| 14-02-2018 | brute_force | FTP-BruteForce, SSH-Bruteforce |
| 15-02-2018 | dos | DoS attacks-GoldenEye, DoS attacks-Slowloris |
| 21-02-2018 | ddos | DDOS attack-HOIC, DDOS attack-LOIC-UDP |
| 22-02-2018 | web_attack | Brute Force -Web, Brute Force -XSS, SQL Injection |
| 02-03-2018 | botnet | Bot |

`xgb-2026.11.4` and `iso-2026.11.4` are trained on all five days, with the 72 features that remain
after the shortcut features are left out. The random split is now stratified by dataset label, so
that the 34 `SQL Injection` rows are in both parts.

### Summary

| Capture day | Attack class | Class known: test rows given their class / raising an alert | Benign rows alerted, day in training | Benign rows alerted, day not in training | Class not in training: rows alerted as another attack | flagged by the Isolation Forest | reported by either |
|---|---|---|---|---|---|---|---|
| 14-02-2018 | brute_force | 0.9970 / 0.9970 (40,000 rows) | 0.0132 | 0.0085 | 0.0000 (16 of 380,949) | 0.0000 | 0.0000 |
| 15-02-2018 | dos | 0.9955 / 0.9957 (10,499 rows) | 0.0154 | 0.0160 | 0.0001 (6 of 52,498) | 0.1364 | 0.1366 |
| 21-02-2018 | ddos | 0.9713 / 0.9989 (40,000 rows) | 0.0003 | 0.0110 | 0.0451 (31,034 of 687,742) | 0.0000 | 0.0451 |
| 22-02-2018 | web_attack | 0.6438 / 0.6986 (73 rows) | 0.0128 | 0.0129 | 0.0773 (28 of 362) | 0.1022 | 0.1796 |
| 02-03-2018 | botnet | 0.9937 / 0.9997 (40,000 rows) | 0.0115 | 0.0114 | 0.4986 (142,702 of 286,191) | 0.0000 | 0.4986 |

How to read the columns:

* **Class known**: `xgb-2026.11.4` on its test split.
* **Benign rows alerted, day in training**: `xgb-2026.11.4` on every benign row of that day's file
  (160,000 of the 3,835,133 benign rows of the five files were training rows).
* **Benign rows alerted, day not in training**: a model trained on the other four days, on every
  benign row of the day it has not seen (leave-one-day-out).
* **Class not in training**: a model trained on all five days without the rows of that class,
  scoring every row of the class (leave-one-class-out). The Isolation Forest is `iso-2026.11.4`,
  trained on benign rows only.

In short: a class the classifier has been trained on is detected, except web attacks, of which
there are only 362 rows. About 1.2% of benign flows raise an alert, three times the rate of the
earlier models. An attack class the classifier has not been trained on is mostly missed.

### `xgb-2026.11.4`

Random split stratified by dataset label: 682,288 training rows, 170,572 test rows. Accuracy 0.9878,
macro F1 0.9549.

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9941 | 0.9877 | 0.9908 | 40,000 |
| dos | 0.9991 | 0.9955 | 0.9973 | 10,499 |
| ddos | 0.9880 | 0.9713 | 0.9796 | 40,000 |
| brute_force | 0.9953 | 0.9970 | 0.9962 | 40,000 |
| botnet | 0.9711 | 0.9937 | 0.9823 | 40,000 |
| web_attack | 1.0000 | 0.6438 | 0.7833 | 73 |

Benign false-positive rate: 0.0123. 494 of the 40,000 benign test rows are given an attack class;
490 of them with a probability of at least 0.5, which is what raises an alert.

Confusion matrix, rows true and columns predicted:

| True / predicted | benign | dos | ddos | brute_force | botnet | web_attack |
|---|---|---|---|---|---|---|
| benign | 39,506 | 9 | 223 | 187 | 75 | 0 |
| dos | 45 | 10,452 | 2 | 0 | 0 | 0 |
| ddos | 42 | 0 | 38,853 | 0 | 1,105 | 0 |
| brute_force | 121 | 0 | 0 | 39,879 | 0 | 0 |
| botnet | 7 | 0 | 244 | 0 | 39,749 | 0 |
| web_attack | 21 | 0 | 3 | 0 | 2 | 47 |

`ddos` and `botnet` are confused with each other (1,105 and 244 rows); such a row still raises an
alert, with the wrong class.

Per dataset label. Precision is given per class above: a prediction names a class, not a label.

| Dataset label | Test rows | Given its class | Recall | Raising an alert | Share | Identical to a training row |
|---|---|---|---|---|---|---|
| FTP-BruteForce | 20,319 | 20,319 | 1.0000 | 20,319 | 1.0000 | 20,319 (1.0000) |
| SSH-Bruteforce | 19,681 | 19,560 | 0.9939 | 19,560 | 0.9939 | 9,902 (0.5031) |
| DoS attacks-GoldenEye | 8,301 | 8,272 | 0.9965 | 8,274 | 0.9967 | 58 (0.0070) |
| DoS attacks-Slowloris | 2,198 | 2,180 | 0.9918 | 2,180 | 0.9918 | 305 (0.1388) |
| DDOS attack-HOIC | 39,900 | 38,753 | 0.9713 | 39,857 | 0.9989 | 28,535 (0.7152) |
| DDOS attack-LOIC-UDP | 100 | 100 | 1.0000 | 100 | 1.0000 | 0 (0.0000) |
| Brute Force -Web | 50 | 28 | 0.5600 | 31 | 0.6200 | 21 (0.4200) |
| Brute Force -XSS | 16 | 15 | 0.9375 | 16 | 1.0000 | 1 (0.0625) |
| SQL Injection | 7 | 4 | 0.5714 | 4 | 0.5714 | 2 (0.2857) |
| Bot | 40,000 | 39,749 | 0.9937 | 39,987 | 0.9997 | 19,823 (0.4956) |
| Benign | 40,000 | 39,506 | 0.9877 | 490 (false positives) | 0.0123 | 8,036 (0.2009) |
| all | 170,572 | | | | | 87,002 (0.5101) |

The web attack figures rest on very few rows: 31 of 50, 16 of 16 and 4 of 7.

Features by gain (the trees split on 53 of the 72 features):

| Feature | Share of total gain | Splits | Distinct thresholds |
|---|---|---|---|
| Bwd Pkts/s | 0.1788 | 762 | 83 |
| Fwd IAT Max | 0.1272 | 2541 | 144 |
| Fwd IAT Tot | 0.1006 | 2736 | 167 |
| Fwd IAT Min | 0.0967 | 3438 | 203 |
| Flow IAT Mean | 0.0885 | 3486 | 211 |
| Fwd Act Data Pkts | 0.0757 | 310 | 26 |
| Flow Duration | 0.0580 | 5638 | 210 |
| Bwd Pkt Len Std | 0.0516 | 398 | 22 |
| Bwd Pkt Len Mean | 0.0399 | 329 | 29 |
| Pkt Len Max | 0.0343 | 388 | 27 |

Shuffle test:

| Shuffled feature | Accuracy | Attack rows alerted | Change | Benign rows alerted | Change |
|---|---|---|---|---|---|
| none | 0.9878 | 0.9981 | | 0.0123 | |
| Bwd Pkts/s | 0.8779 | 0.8548 | -0.1433 | 0.0125 | +0.0002 |
| Fwd IAT Max | 0.9555 | 0.9945 | -0.0037 | 0.0106 | -0.0016 |
| Fwd IAT Tot | 0.9643 | 0.9787 | -0.0195 | 0.0096 | -0.0027 |
| Fwd IAT Min | 0.9011 | 0.8831 | -0.1150 | 0.0115 | -0.0008 |
| Flow IAT Mean | 0.9799 | 0.9872 | -0.0110 | 0.0180 | +0.0057 |

Shortcut check per class: the gain of the trees of each class, and the share of its test rows that
still raise an alert when its most important feature is shuffled. A class is a single rule when one
feature carries at least 0.50 of its gain through at most 2 distinct thresholds.

| Class | Features with the most gain: share (distinct thresholds) | Features used | Rows alerted | With the top feature shuffled | Single rule |
|---|---|---|---|---|---|
| dos | Flow IAT Mean 0.6452 (40); Bwd Pkt Len Std 0.0648 (6); Tot Bwd Pkts 0.0545 (5) | 49 | 0.9957 | 0.9628 | no |
| ddos | Fwd IAT Min 0.4280 (72); Flow Duration 0.2364 (98); Fwd IAT Tot 0.1056 (75) | 38 | 0.9989 | 0.6327 | no |
| brute_force | Bwd Pkts/s 0.6396 (22); Fwd Act Data Pkts 0.3256 (5); Flow Duration 0.0074 (57) | 40 | 0.9970 | 0.5322 | no |
| botnet | Fwd IAT Max 0.5746 (44); Fwd IAT Tot 0.3444 (48); Pkt Len Std 0.0156 (5) | 46 | 0.9997 | 0.9937 | no |
| web_attack | Tot Fwd Pkts 0.1823 (7); Fwd IAT Min 0.1233 (98); Bwd Pkts/s 0.1012 (6) | 40 | 0.6986 | 0.6986 | no |

No class is detected through one feature and one or two thresholds. `brute_force` and `ddos` still
depend strongly on one feature each: with it shuffled, the detection of the class falls to 0.5322
and 0.6327. `dos` and `botnet` hardly change.

Confidence of the alerts. The response policy acts on confidence (0.90 and above: block, 0.70 to
0.89: throttle, below: alert only), so it matters how sure the model is when it is wrong.

| Alert only when the probability is at least | Benign test rows alerted | dos | ddos | brute_force | botnet | web_attack |
|---|---|---|---|---|---|---|
| 0.50 (the agent's rule) | 490 of 40,000 (0.0123) | 0.9957 | 0.9989 | 0.9970 | 0.9997 | 0.6986 |
| 0.70 | 342 (0.0086) | 0.9951 | 0.9898 | 0.9933 | 0.9909 | 0.6986 |
| 0.90 | 252 (0.0063) | 0.9948 | 0.9685 | 0.9893 | 0.9032 | 0.6712 |
| 0.99 | 124 (0.0031) | 0.9825 | 0.7622 | 0.9774 | 0.5044 | 0.5753 |

Of the 490 benign rows that raise an alert, 252 do so with a confidence of 0.90 or more, 90 between
0.70 and 0.89 and 148 below 0.70. They are taken for `ddos` (223), `brute_force` (187), `botnet`
(71) and `dos` (9).

### Benign false positives: day in training and day not in training

Leave-one-day-out: for each day, both models are trained on the other four days and then score
every benign row of the day they have not seen. Next to it, the models trained on all five days.

| Day | Benign rows | XGBoost, day in training | XGBoost, day not in training | Isolation Forest, day in training | Isolation Forest, day not in training | Either model, day not in training |
|---|---|---|---|---|---|---|
| 14-02-2018 | 667,626 | 8,781 (0.0132) | 5,648 (0.0085) | 6,316 (0.0095) | 6,680 (0.0100) | 12,327 (0.0185) |
| 15-02-2018 | 996,077 | 15,310 (0.0154) | 15,970 (0.0160) | 13,841 (0.0139) | 14,253 (0.0143) | 30,223 (0.0303) |
| 21-02-2018 | 360,833 | 95 (0.0003) | 3,964 (0.0110) | 298 (0.0008) | 305 (0.0008) | 4,269 (0.0118) |
| 22-02-2018 | 1,048,213 | 13,427 (0.0128) | 13,480 (0.0129) | 10,728 (0.0102) | 12,197 (0.0116) | 25,677 (0.0245) |
| 02-03-2018 | 762,384 | 8,759 (0.0115) | 8,723 (0.0114) | 7,246 (0.0095) | 8,033 (0.0105) | 16,756 (0.0220) |

* On three days the rate is nearly the same whether the day was in training or not (15-02, 22-02,
  02-03).
* On 14-02 it is lower when the day is left out. That model has no `brute_force` class, and
  `brute_force` is what 3,235 benign rows of that day are taken for by `xgb-2026.11.4`. The two
  columns compare models with a different number of classes.
* The benign traffic of 21-02 is unlike the other days (`docs/datasets.md`). With the day in
  training almost none of it is alerted; without it 3,964 rows are, and 39,973 rows (0.1108) have an
  attack class as their most likely class, most of them `dos`, without reaching a probability of 0.5.
* With both models together, between 1.2% and 3.0% of the benign flows of an unseen day raise an
  alert. The Isolation Forest part of that is capped at a confidence of 0.69.

Each model of this test has its own test split too; the benign false-positive rates there are
0.0079, 0.0118, 0.0080, 0.0120 and 0.0127 (models without 14-02, 15-02, 21-02, 22-02, 02-03).

### An attack the classifier has never seen

Leave-one-class-out: XGBoost is trained on all five days without the rows of one attack class and
then scores every row of that class. `iso-2026.11.4` scores the same rows. `Reported by either` is
what the detection agent would raise.

| Class left out | Dataset label | Rows | Taken for benign | Alerted as another attack class | Flagged by the Isolation Forest | Reported by either |
|---|---|---|---|---|---|---|
| brute_force | FTP-BruteForce | 193,360 | 193,360 (1.0000) | 0 | 0 | 0 (0.0000) |
| brute_force | SSH-Bruteforce | 187,589 | 187,573 (0.9999) | 16 (0.0001) | 0 | 16 (0.0001) |
| dos | DoS attacks-GoldenEye | 41,508 | 41,502 (0.9999) | 6 (0.0001) | 110 (0.0027) | 116 (0.0028) |
| dos | DoS attacks-Slowloris | 10,990 | 10,990 (1.0000) | 0 | 7,053 (0.6418) | 7,053 (0.6418) |
| ddos | DDOS attack-HOIC | 686,012 | 654,978 (0.9548) | 31,034 (0.0452), as botnet | 0 | 31,034 (0.0452) |
| ddos | DDOS attack-LOIC-UDP | 1,730 | 1,730 (1.0000) | 0 | 0 | 0 (0.0000) |
| web_attack | Brute Force -Web | 249 | 224 (0.8996) | 24 (0.0964), as ddos or botnet | 0 | 24 (0.0964) |
| web_attack | Brute Force -XSS | 79 | 75 (0.9494) | 3 (0.0380) | 37 (0.4684) | 40 (0.5063) |
| web_attack | SQL Injection | 34 | 33 (0.9706) | 1 (0.0294) | 0 | 1 (0.0294) |
| botnet | Bot | 286,191 | 143,489 (0.5014) | 142,702 (0.4986), as ddos | 0 | 142,702 (0.4986) |

`Taken for benign` counts the rows whose most likely class is benign; a few more rows have an
attack class as most likely class but stay below a probability of 0.5 and raise no alert.

The stricter variant leaves the whole day out, so that the Isolation Forest has not seen the benign
traffic of that day either (the leave-one-day-out models):

| Dataset label | Rows | Alerted as another attack class | Flagged by the Isolation Forest | Reported by either |
|---|---|---|---|---|
| FTP-BruteForce | 193,360 | 0 | 0 | 0 (0.0000) |
| SSH-Bruteforce | 187,589 | 18 | 0 | 18 (0.0001) |
| DoS attacks-GoldenEye | 41,508 | 6 | 149 (0.0036) | 155 (0.0037) |
| DoS attacks-Slowloris | 10,990 | 0 | 5,629 (0.5122) | 5,629 (0.5122) |
| DDOS attack-HOIC | 686,012 | 36,494 (0.0532) | 0 | 36,494 (0.0532) |
| DDOS attack-LOIC-UDP | 1,730 | 0 | 0 | 0 (0.0000) |
| Brute Force -Web | 249 | 24 (0.0964) | 67 (0.2691) | 91 (0.3655) |
| Brute Force -XSS | 79 | 4 (0.0506) | 37 (0.4684) | 41 (0.5190) |
| SQL Injection | 34 | 1 (0.0294) | 0 | 1 (0.0294) |
| Bot | 286,191 | 142,578 (0.4982) | 0 | 142,578 (0.4982) |

The measured answer to "what happens with an attack the model has never seen":

* Brute force, the GoldenEye DoS, the UDP flood and SQL injection go through unreported: between 0
  and 3% of their rows raise any alert.
* The HOIC flood is reported for about 5% of its flows. A flood of 686,012 flows would still be
  noticed through tens of thousands of alerts, but each flow is far more likely to pass than not.
* Half of the Bot flows are reported, as `ddos`: the alert is raised with the wrong class.
* The Isolation Forest reports about half to two thirds of Slowloris and half of the XSS flows, and
  a quarter of the web brute-force flows only when it has not seen the benign traffic of that day.
  It reports 0.3% of the GoldenEye flows and no flow of the other six labels.
* The classifier does not say "unknown": a flow that fits no class it knows is called benign.

### Isolation Forest

`iso-2026.11.4` is trained on 160,000 benign rows of the five days (threshold 0.6363). It has seen
no attack row, so every attack row of the files is new to it.

| Dataset label | Rows in the files | Flagged | Share | Test rows | Flagged | Share |
|---|---|---|---|---|---|---|
| DoS attacks-Slowloris | 10,990 | 7,053 | 0.6418 | 2,198 | 1,394 | 0.6342 |
| Brute Force -XSS | 79 | 37 | 0.4684 | 16 | 10 | 0.6250 |
| DoS attacks-GoldenEye | 41,508 | 110 | 0.0027 | 8,301 | 24 | 0.0029 |
| Brute Force -Web | 249 | 0 | 0.0000 | 50 | 0 | 0.0000 |
| SQL Injection | 34 | 0 | 0.0000 | 7 | 0 | 0.0000 |
| DDOS attack-HOIC | 686,012 | 0 | 0.0000 | 39,900 | 0 | 0.0000 |
| DDOS attack-LOIC-UDP | 1,730 | 0 | 0.0000 | 100 | 0 | 0.0000 |
| FTP-BruteForce | 193,360 | 0 | 0.0000 | 20,319 | 0 | 0.0000 |
| SSH-Bruteforce | 187,589 | 0 | 0.0000 | 19,681 | 0 | 0.0000 |
| Bot | 286,191 | 0 | 0.0000 | 40,000 | 0 | 0.0000 |
| Benign | | | | 40,000 | 400 | 0.0100 |

It flags two of the ten attack labels to a useful degree and seven not at all. The cap on the
confidence of its alerts (0.69, `ALERT_ONLY`) is unchanged.

### The three model versions side by side

`xgb-2026.11.2` and `xgb-2026.11.3` were also run on the three days added last, which neither of
them was trained on.

| | `xgb-2026.11.2` | `xgb-2026.11.3` | `xgb-2026.11.4` |
|---|---|---|---|
| Trained on | 14-02 | 14-02, 15-02 | all five days |
| Classes | benign, brute_force | benign, dos, brute_force | benign, dos, ddos, brute_force, botnet, web_attack |
| Accuracy on its test split | 0.9961 | 0.9958 | 0.9878 |
| Benign false-positive rate on its test split | 0.0038 | 0.0049 | 0.0123 |
| Benign rows alerted on days outside its training | 15-02: 0.0041; 21-02: 0.0002; 22-02: 0.0039; 02-03: 0.0036 | 21-02: 0.0578; 22-02: 0.0042; 02-03: 0.0042 | 0.0085 to 0.0160 (leave-one-day-out) |
| FTP-BruteForce / SSH-Bruteforce alerted | 1.0000 / 0.9919 | 1.0000 / 0.9921 | 1.0000 / 0.9939 |
| DoS GoldenEye / Slowloris alerted | 0 of 41,508 / 0 of 10,990 | 0.9990 / 0.9916 | 0.9967 / 0.9918 |
| DDOS HOIC / LOIC-UDP alerted | 1,647 of 686,012 (0.0024) / 0 of 1,730 | 63 of 686,012 (0.0001) / 0 of 1,730 | 0.9989 / 1.0000 |
| Bot alerted | 0 of 286,191 | 0 of 286,191 | 0.9997 |
| Brute Force -Web / -XSS / SQL Injection alerted | 0 of 249 / 0 of 79 / 1 of 34 | 33 of 249 / 0 of 79 / 2 of 34 | 31 of 50 / 16 of 16 / 4 of 7 |

For a class a model knows, the figure is from its test split; for a class it does not know, from
every row of the class in the files. `xgb-2026.11.3` takes 20,781 benign rows of 21-02 for `dos`.

Each attack class that is added brings its own false positives: the benign alert rate goes from
about 0.4% with one attack class to about 1.2% with five. The two earlier models report none of the
Bot flows and next to none of the DDoS flows.

### What is still missing

* Recall on a known attack class in a capture the model has not seen. Each attack class occurs on
  one day only, so the days cannot be used to test this. It needs a second capture of the same
  kind of attack, or the lab testbed.
* 0.5101 of the test rows of `xgb-2026.11.4` are identical to a training row (`FTP-BruteForce`
  1.0000, `DDOS attack-HOIC` 0.7152, `Bot` 0.4956). The recall on those labels is partly
  memorisation.
* The web attack class has 362 rows. Its figures are counts of a few dozen flows.

### How to reproduce

```
python ml/prepare_dataset.py --files "Wednesday-14-02*" "Thursday-15-02*" "Wednesday-21-02*" "Thursday-22-02*" "Friday-02-03*" --as-dataset
python ml/train_xgboost.py --version xgb-2026.11.4 --validation-size 0
python ml/train_isoforest.py --version iso-2026.11.4
python ml/evaluate.py --model ml/models/xgb-2026.11.4
python ml/evaluate.py --model ml/models/iso-2026.11.4
```

Leave one day out, for example 21-02-2018:

```
python ml/prepare_dataset.py --files "Wednesday-14-02*" "Thursday-15-02*" "Wednesday-21-02*" "Thursday-22-02*" "Friday-02-03*" --exclude-files "Wednesday-21-02*" --as-dataset
python ml/train_xgboost.py --version xgb-lodo-21-02 --validation-size 0
python ml/train_isoforest.py --version iso-lodo-21-02
python ml/evaluate.py --model ml/models/xgb-lodo-21-02 --csv ml/data/cse-cic-ids2018/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv --anomaly-model ml/models/iso-lodo-21-02
```

Leave one class out, for example botnet:

```
python ml/prepare_dataset.py --files "Wednesday-14-02*" "Thursday-15-02*" "Wednesday-21-02*" "Thursday-22-02*" "Friday-02-03*" --exclude-class botnet --as-dataset
python ml/train_xgboost.py --version xgb-loco-botnet --validation-size 0
python ml/evaluate.py --model ml/models/xgb-loco-botnet --csv ml/data/cse-cic-ids2018/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv --anomaly-model ml/models/iso-2026.11.4
```

A model on every row of a file, for example the benign rows per day or an older model on a new day:

```
python ml/evaluate.py --model ml/models/xgb-2026.11.4 --csv ml/data/cse-cic-ids2018/Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv --anomaly-model ml/models/iso-2026.11.4
```

Run the first block last, so that the processed split on disk is the one of `xgb-2026.11.4`. The
table of alert confidences was computed by hand from the same test split.

These commands were brought up to date when the other five files were added. `--files` names the
five files that were in the folder at the time; with it the preparation gives exactly the split
`xgb-2026.11.4` was trained on. `--validation-size 0` fits the model on all of `train.parquet`
and chooses no alert thresholds, as `train_xgboost.py` did then (section "Ten capture days").

## Ten capture days

Recorded on 2026-11-22. Every number below was measured; nothing is estimated. All ten days of
CSE-CIC-IDS2018 are now used: 16,232,943 labelled rows (`docs/datasets.md` has the files). Five
days are new:

| Capture day | Attack class | Dataset labels | The class was already known from |
|---|---|---|---|
| 16-02-2018 | dos | DoS attacks-Hulk, DoS attacks-SlowHTTPTest | 15-02-2018 |
| 20-02-2018 | ddos | DDoS attacks-LOIC-HTTP | 21-02-2018 |
| 23-02-2018 | web_attack | Brute Force -Web, Brute Force -XSS, SQL Injection | 22-02-2018 |
| 28-02-2018 | infiltration | Infilteration | new class |
| 01-03-2018 | infiltration | Infilteration | new class |

Four attack classes now occur on two capture days each. For the first time the recall on a class
the model knows can be measured on a day it has not seen: a model is trained on nine days and
scores the tenth. `brute_force` (14-02) and `botnet` (02-03) still occur on one day only.

`xgb-2026.11.5` and `iso-2026.11.5` are trained on all ten days, with the 72 features that remain
after the shortcut features are left out. Two things are new in training (`ml/README.md`): 12.5% of
the training rows are held out as a validation split, and on it an alert threshold is chosen for
every attack class so that at most 0.5% of the benign rows raise an alert. The detection agent
applies these thresholds. Until now every class alerted at a probability of 0.5.

**The ten-day models are weaker than the five-day models and have not been activated.**
`xgb-2026.11.2` and `iso-2026.11.2` are still the active models. The reasons are in "Why the
ten-day model is weaker" and "Replay check" below.

### Summary

| Class | Class in training, same days: recall at 0.5 -> at the thresholds | Class in training, day not in training: rows alerted with the right class at 0.5 -> at the thresholds | Class not in training (five-day run): rows reported by the classifier or the Isolation Forest |
|---|---|---|---|
| dos | 0.6577 -> 0.2731 | 16-02: 0.0008 -> 0.0008 (601,802 rows)<br>15-02: 0.0001 -> 0.0000 (52,498 rows) | 0.1366 (52,498 rows) |
| ddos | 0.8150 -> 0.5402 | 20-02: 0.0020 -> 0.0019 (576,191 rows)<br>21-02: 0.0025 -> 0.0025 (687,742 rows) | 0.0451 (687,742 rows) |
| brute_force | 0.9469 -> 0.9469 | not measurable: the class occurs on one day | 0.0000 (380,949 rows) |
| botnet | 0.9872 -> 0.9493 | not measurable: the class occurs on one day | 0.4986 (286,191 rows) |
| web_attack | 0.6324 -> 0.6324 | 23-02: 0.4240 -> 0.4240 (566 rows)<br>22-02: 0.5608 -> 0.5608 (362 rows) | 0.1796 (362 rows) |
| infiltration | 0.5374 -> 0.0016 | 01-03: 0.1824 -> 0.0048 (93,063 rows)<br>28-02: 0.2188 -> 0.0083 (68,871 rows) | not measured: the class was not in the five-day run |
| benign rows that raise an alert | 0.1651 -> 0.0062 | 0.0007 to 0.4136 -> 0.0002 to 0.0880 (eight days) | - |

How to read the columns:

* **Class in training, same days**: `xgb-2026.11.5` on its test split, which holds rows of the same
  ten days as the training split. Recall counts the rows that raise an alert for their own class.
* **Class in training, day not in training**: a model trained on the other nine days scores every
  row of the class on the day it has not seen. It knows the class from the other day of that class.
  Its thresholds are chosen on its own validation split, which has no row of the test day.
* **Class not in training**: quoted from "Five capture days" (a model trained on five days without
  the class). That run was not repeated on ten days.
* **Benign rows that raise an alert**: the share of benign rows, on the test split and on every
  benign row of the eight days that were left out in turn.

What the table says, plainly:

* **Recall on a known class does not carry over to a day the model has not seen.** For `dos` and
  `ddos` the two days of a class hold different attack tools, and the model gives the rows of the
  unseen day another class. At 0.5 it alerts 0.0010 of the Hulk rows, 0.0001 of the GoldenEye rows,
  0.0000 of the HOIC rows and 0.0020 of the LOIC-HTTP rows with the right class, and no more at the
  thresholds. Many of these rows do raise an alert, under another class: 0.8308 of the Hulk rows,
  0.9985 of the HOIC rows and 0.9687 of the LOIC-HTTP rows at 0.5, and 0.3716, 0.2904 and 0.2577 at
  the thresholds. The one exception is `DDOS attack-LOIC-UDP`: 0.9942 of its 1,730 rows are alerted
  as `ddos`.
* **`web_attack` is weak on the same days and weaker on an unseen day.** On the same days 0.6324 of
  the 185 test rows are alerted with their class. On an unseen day it is 0.4240 of the 566 rows of
  23-02 and 0.5608 of the 362 rows of 22-02. The class has 928 rows in all.
* **`infiltration` is not detected.** At the chosen thresholds 0.0016 of the infiltration test rows
  are alerted with their class. On an unseen day the infiltration rows raise an alert about as
  often as the benign rows of that day: 0.0770 against 0.0520 on 01-03, and 0.0830 against 0.0880
  on 28-02.
* **An attack class that was not in training is mostly missed.** In the five-day run between 0.00
  and 0.18 of the rows of such a class were reported, and half of the `Bot` rows under a wrong
  class.
* **`brute_force` and `botnet` are detected on the day they were trained on** (0.9469 and 0.9493 at
  the thresholds). Each occurs on one day, so there is no figure for another day. For the classes
  that have a second day the same-day figure did not carry over.
* **Benign alerts.** At 0.5 0.1651 of the benign test rows raise an alert: with the infiltration
  class the model cannot be used at 0.5. At the chosen thresholds it is 0.0062 on the test split.
  On the eight days that were left out in turn it is between 0.0002 and 0.0880; it is above 1% on
  16-02-2018 (0.0473), 28-02-2018 (0.0880) and 01-03-2018 (0.0520).
* **The same-day figures are partly memorisation.** 0.5058 of the test rows are identical to a
  training row.

### Why the ten-day model is weaker

`xgb-2026.11.4`, trained on five days, had an accuracy of 0.9878 and gave an attack class to 0.0123
of the benign test rows. `xgb-2026.11.5` has an accuracy of 0.8081 and gives an attack class to
0.1799 of the benign test rows. The model and its settings are the same; the difference is in the
five files that were added. Four things were measured.

1. **`Infilteration` rows cannot be told from benign rows.** On 28-02-2018 0.8463 of the
   `Infilteration` rows have a feature vector that also occurs in a `Benign` row of the same file
   (0.4415 on 01-03-2018). In the test split 6,322 of the 40,000 benign rows are taken for
   `infiltration` and 11,348 of the 32,387 infiltration rows are taken for benign. This one class
   causes 5,922 of the 6,605 benign alerts at 0.5. The preparation makes it worse: it keeps every
   `Infilteration` row and one benign row in 67, so a vector that is mostly benign in the files is
   mostly `Infilteration` in the training rows.
2. **`DoS attacks-SlowHTTPTest` (16-02) is the same traffic as `FTP-BruteForce` (14-02).** 139,884
   of the 139,890 SlowHTTPTest rows have a feature vector that also occurs as `FTP-BruteForce`
   (`docs/datasets.md`). The dataset calls one `dos` and the other `brute_force`, and the mapping
   follows the dataset. Of the 8,515 SlowHTTPTest test rows 4,594 are taken for `brute_force`, and
   of the 20,309 FTP-BruteForce rows 1,698 are taken for `dos`. At 0.5 such a row still raises an
   alert (0.9964 of the SlowHTTPTest rows), under one class or the other.
3. **The HTTP floods of two days are copies of each other.** `DoS attacks-Hulk` (16-02) is `dos`
   and `DDOS attack-HOIC` (21-02) is `ddos`. 0.6566 of the HOIC test rows have a feature vector
   that also occurs in a `dos` row of the training split, and 0.5276 of the Hulk rows one that also
   occurs in a `ddos` row. 6,405 of the 28,240 Hulk test rows are taken for `ddos` and 6,359 of the
   21,663 HOIC rows for `dos`. Such a row raises an alert at 0.5, because one of the two classes is
   still the most likely one. Its probability is split between the two classes (the median
   probability of the most likely class is 0.653 for Hulk and 0.614 for HOIC), so it does not reach
   a high threshold: at the chosen thresholds 0.3363 of the Hulk rows and 0.2576 of the HOIC rows
   raise an alert, against 0.9622 and 0.9833 at 0.5.
4. **Benign rows that are exact copies of attack rows.** 218 of the 247 benign test rows that still
   raise an alert at the chosen thresholds have a feature vector that is identical to an attack row
   of the training split; 174 of them are copies of `brute_force` rows. No threshold removes these
   alerts without also removing the attack rows they are copies of.

The table shows how common such copies are. For every attack label it gives the share of the test
rows whose feature vector (72 features) also occurs in the training split under another class.

| Dataset label | Class | Test rows | Vector also occurs as benign | Vector also occurs as another attack class (the most common one) |
|---|---|---|---|---|
| Bot | botnet | 40,000 | 0.2003 | dos 0.4956 |
| Brute Force -Web | web_attack | 122 | 0.2377 | dos 0.2705 |
| Brute Force -XSS | web_attack | 46 | 0.1304 | dos 0.2609 |
| DDOS attack-HOIC | ddos | 21,663 | 0.0598 | dos 0.6566 |
| DDOS attack-LOIC-UDP | ddos | 59 | 0.0000 | - |
| DDoS attacks-LOIC-HTTP | ddos | 18,279 | 0.0000 | dos 0.0008 |
| DoS attacks-GoldenEye | dos | 2,563 | 0.0000 | - |
| DoS attacks-Hulk | dos | 28,240 | 0.1133 | ddos 0.5276 |
| DoS attacks-SlowHTTPTest | dos | 8,515 | 0.9758 | brute_force 1.0000 |
| DoS attacks-Slowloris | dos | 682 | 0.0088 | infiltration 0.0073 |
| FTP-BruteForce | brute_force | 20,309 | 0.9837 | dos 0.9999 |
| Infilteration | infiltration | 32,387 | 0.3560 | dos 0.1298 |
| SQL Injection | web_attack | 17 | 0.2941 | infiltration 0.2941 |
| SSH-Bruteforce | brute_force | 19,691 | 0.5005 | infiltration 0.5005 |

These counts are for the 72 features the model is trained on, without `Dst Port` and the other five
shortcut features. A flow that carries no payload, or a short flow with a common shape, then has
the same feature vector whatever it belongs to. Only `DoS attacks-SlowHTTPTest` and
`FTP-BruteForce` were also compared with all 78 features; they are the same there too.

### `xgb-2026.11.5`

1,162,862 of the 16,232,943 rows are kept by the cap of 200,000 rows per class. The random split,
stratified by dataset label, gives 930,289 training rows and 232,573 test rows. 116,287 of the
training rows are the validation split; the model is fitted on the other 814,002. Accuracy 0.8081,
macro F1 0.7893. In this table and in the confusion matrix the class of a row is its most likely
class; no threshold is applied.

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.7332 | 0.8201 | 0.7742 | 40,000 |
| dos | 0.7341 | 0.6705 | 0.7009 | 40,000 |
| ddos | 0.8226 | 0.8183 | 0.8204 | 40,001 |
| brute_force | 0.8405 | 0.9510 | 0.8924 | 40,000 |
| botnet | 0.9502 | 0.9896 | 0.9695 | 40,000 |
| web_attack | 0.8931 | 0.6324 | 0.7405 | 185 |
| infiltration | 0.7293 | 0.5507 | 0.6276 | 32,387 |

Benign false-positive rate: 0.1799. 7,196 of the 40,000 benign test rows are given an attack class,
6,605 of them with a probability of at least 0.5.

Confusion matrix, rows true and columns predicted:

| True / predicted | benign | dos | ddos | brute_force | botnet | web_attack | infiltration |
|---|---|---|---|---|---|---|---|
| benign | 32,804 | 388 | 160 | 256 | 56 | 14 | 6,322 |
| dos | 374 | 26,822 | 6,780 | 4,594 | 1,416 | 0 | 14 |
| ddos | 169 | 6,531 | 32,732 | 0 | 548 | 0 | 21 |
| brute_force | 7 | 1,699 | 1 | 38,039 | 0 | 0 | 254 |
| botnet | 0 | 406 | 10 | 0 | 39,582 | 0 | 2 |
| web_attack | 41 | 14 | 2 | 0 | 4 | 117 | 7 |
| infiltration | 11,348 | 678 | 108 | 2,366 | 50 | 0 | 17,837 |

Per dataset label. "Given its class" is the recall of the label, without a threshold. The last
column is the share of the test rows of the label whose feature vector is identical to a training
row; for those rows the recall is partly memorisation.

| Dataset label | Test rows | Given its class | Recall | Alerted at 0.5 | Alerted at the thresholds | Alerted with its class at the thresholds | Identical to a training row |
|---|---|---|---|---|---|---|---|
| Benign | 40,000 | 32,804 | 0.8201 | 0.1651 | 0.0062 | - | 0.2464 |
| Bot | 40,000 | 39,582 | 0.9896 | 0.9925 | 0.9493 | 0.9493 | 0.4956 |
| Brute Force -Web | 122 | 76 | 0.6230 | 0.6967 | 0.6230 | 0.6230 | 0.2869 |
| Brute Force -XSS | 46 | 31 | 0.6739 | 0.8261 | 0.7174 | 0.6739 | 0.2609 |
| DDOS attack-HOIC | 21,663 | 14,751 | 0.6809 | 0.9833 | 0.2576 | 0.2364 | 0.7330 |
| DDOS attack-LOIC-UDP | 59 | 59 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| DDoS attacks-LOIC-HTTP | 18,279 | 17,922 | 0.9805 | 0.9898 | 0.8993 | 0.8987 | 0.0018 |
| DoS attacks-GoldenEye | 2,563 | 2,186 | 0.8529 | 0.9973 | 0.6957 | 0.6656 | 0.0035 |
| DoS attacks-Hulk | 28,240 | 20,040 | 0.7096 | 0.9622 | 0.3363 | 0.3027 | 0.7032 |
| DoS attacks-SlowHTTPTest | 8,515 | 3,921 | 0.4605 | 0.9964 | 0.5393 | 0.0000 | 1.0000 |
| DoS attacks-Slowloris | 682 | 675 | 0.9897 | 0.9897 | 0.9809 | 0.9809 | 0.1114 |
| FTP-BruteForce | 20,309 | 18,609 | 0.9163 | 0.9990 | 0.9161 | 0.9161 | 0.9999 |
| Infilteration | 32,387 | 17,837 | 0.5507 | 0.6290 | 0.0742 | 0.0016 | 0.4112 |
| SQL Injection | 17 | 10 | 0.5882 | 0.7647 | 0.5882 | 0.5882 | 0.2941 |
| SSH-Bruteforce | 19,691 | 19,430 | 0.9867 | 0.9798 | 0.9787 | 0.9787 | 0.5029 |

0.5058 of all test rows are identical to a training row (117,625 of 232,573).

Features by gain (the trees split on 55 of the 72 features):

| Feature | Share of total gain | Splits | Distinct thresholds |
|---|---|---|---|
| Fwd IAT Tot | 0.1716 | 4,848 | 230 |
| Bwd Pkts/s | 0.1441 | 2,736 | 178 |
| Fwd IAT Min | 0.0652 | 7,116 | 251 |
| Fwd Act Data Pkts | 0.0648 | 1,226 | 54 |
| Fwd Pkt Len Mean | 0.0515 | 2,008 | 202 |
| Flow Duration | 0.0475 | 12,498 | 252 |
| Flow Byts/s | 0.0388 | 3,506 | 208 |
| Bwd Pkt Len Std | 0.0372 | 1,545 | 114 |
| Flow IAT Min | 0.0328 | 11,429 | 253 |
| Fwd Pkts/s | 0.0294 | 4,555 | 217 |

Shuffle test, with the alert rule at the chosen thresholds:

| Shuffled feature | Accuracy | Attack rows alerted | Change | Benign rows alerted | Change |
|---|---|---|---|---|---|
| none | 0.8081 | 0.6075 | +0.0000 | 0.0062 | +0.0000 |
| Fwd IAT Tot | 0.7505 | 0.4950 | -0.1125 | 0.0037 | -0.0025 |
| Bwd Pkts/s | 0.7061 | 0.4585 | -0.1490 | 0.0054 | -0.0007 |
| Fwd IAT Min | 0.7064 | 0.5073 | -0.1002 | 0.0064 | +0.0003 |
| Fwd Act Data Pkts | 0.8014 | 0.5945 | -0.0130 | 0.0094 | +0.0032 |
| Fwd Pkt Len Mean | 0.7982 | 0.5828 | -0.0247 | 0.0065 | +0.0004 |

Shortcut check per class. No class is detected through a single feature with one or two thresholds.
`brute_force` depends on one feature more than the others: with `Bwd Pkts/s` shuffled the share of
its rows that raise an alert falls from 0.9469 to 0.3845.

| Class | Test rows | Features with the most gain: share (distinct thresholds) | Features used | Rows alerted | Rows alerted, top feature shuffled | Single rule |
|---|---|---|---|---|---|---|
| dos | 40,000 | Flow Byts/s 0.1935 (29); Fwd IAT Min 0.1700 (98); Fwd Pkts/s 0.1328 (89) | 54 | 0.4135 | 0.3751 | no |
| ddos | 40,001 | Flow Duration 0.1806 (139); Fwd Pkt Len Mean 0.1427 (5); Bwd Pkt Len Std 0.1388 (11) | 44 | 0.5519 | 0.5324 | no |
| brute_force | 40,000 | Bwd Pkts/s 0.5678 (22); Fwd Act Data Pkts 0.3037 (3); Flow Byts/s 0.0378 (12) | 39 | 0.9469 | 0.3845 | no |
| botnet | 40,000 | Fwd IAT Tot 0.6658 (72); Pkt Len Mean 0.0987 (24); Fwd Pkt Len Mean 0.0952 (27) | 48 | 0.9493 | 0.7608 | no |
| web_attack | 185 | Fwd Act Data Pkts 0.3397 (12); Flow IAT Min 0.0862 (94); Pkt Len Mean 0.0850 (9) | 52 | 0.6432 | 0.6108 | no |
| infiltration | 32,387 | Bwd Pkt Len Min 0.1391 (157); Bwd Pkts/s 0.1077 (142); Fwd IAT Max 0.0715 (124) | 55 | 0.0742 | 0.0741 | no |

### Operating point

The thresholds are chosen on the validation split: of all combinations that let at most 0.5% of the
benign validation rows raise an alert, the one that silences the smallest share of the attack rows,
every class weighing the same (`ml/README.md`). Recall counts the rows that raise an alert for
their own class; "rows alerted" counts an alert for any attack class.

| Class | Threshold | Test rows | Recall at 0.5 | Recall at the threshold | Rows alerted at 0.5 | Rows alerted at the threshold |
|---|---|---|---|---|---|---|
| dos | 0.9184 | 40,000 | 0.6577 | 0.2731 | 0.9722 | 0.4135 |
| ddos | 0.9455 | 40,001 | 0.8150 | 0.5402 | 0.9863 | 0.5519 |
| brute_force | 0.5000 | 40,000 | 0.9469 | 0.9469 | 0.9896 | 0.9469 |
| botnet | 0.8198 | 40,000 | 0.9872 | 0.9493 | 0.9925 | 0.9493 |
| web_attack | 0.6210 | 185 | 0.6324 | 0.6324 | 0.7351 | 0.6432 |
| infiltration | 0.9937 | 32,387 | 0.5374 | 0.0016 | 0.6290 | 0.0742 |

| Benign rows | Rows | Alerted at 0.5 | Share | Alerted at the thresholds | Share |
|---|---|---|---|---|---|
| validation split (thresholds chosen here) | 20,000 | 3,285 | 0.1643 | 100 | 0.0050 |
| test split | 40,000 | 6,605 | 0.1651 | 247 | 0.0062 |

* At 0.5, the rule used until now, 0.1651 of the benign test rows raise an alert. This model cannot
  be used at 0.5.
* At the chosen thresholds 0.0062 of the benign test rows raise an alert. This is above the 0.5%
  the thresholds were chosen for: they meet it exactly on the validation split (100 of 20,000 rows)
  and not on the test split (247 of 40,000).
* The price is recall. `dos` falls from 0.6577 to 0.2731, `ddos` from 0.8150 to 0.5402 and
  `infiltration` from 0.5374 to 0.0016: with a threshold of 0.9937 the infiltration class is in
  effect switched off. `brute_force`, `botnet` and `web_attack` lose little.

Where the benign alerts come from, by the class the row is taken for:

| Benign rows taken for | Validation, at 0.5 | Validation, at the thresholds | Test, at 0.5 | Test, at the thresholds | of these identical to a training row of that class |
|---|---|---|---|---|---|
| dos | 129 | 4 | 283 | 13 | 4 |
| ddos | 69 | 0 | 156 | 6 | 0 |
| brute_force | 85 | 85 | 176 | 176 | 174 |
| botnet | 21 | 10 | 54 | 39 | 39 |
| web_attack | 4 | 1 | 14 | 12 | 0 |
| infiltration | 2,977 | 0 | 5,922 | 1 | 0 |
| all | 3,285 | 100 | 6,605 | 247 | 217 |

`brute_force` keeps its threshold of 0.5 and with it 85 of the 100 benign alerts that the budget
allows on the validation split. These rows are copies of `brute_force` rows (point 4 above): a
higher threshold would silence them together with the attack rows. What is left of the budget is
too small for the other classes, so their thresholds go up until nearly none of their benign alerts
remain, and their recall goes down with them.

One threshold on the probability that a flow is not benign, in place of one threshold per class,
was measured on the same model and the same validation split. It moves the loss and does not remove
it. 0.0039 of the benign test rows alert, and the share of rows alerted is 0.5991 for dos and
0.7453 for ddos (more than with a threshold per class), 0.6321 for brute_force and 0.4811 for
web_attack (fewer), 0.9628 for botnet and 0.0212 for infiltration. The agent uses the thresholds
per class.

### Recall on a known class, on a day the model has not seen

For each row of the table a model is trained on nine days and scores every row of the tenth. The
class is known to the model from the other day of that class.

| Class | Test day (not in training) | Day of the class in training | Dataset label | Rows | Alerted at 0.5 | Right class at 0.5 | Alerted at the thresholds | Right class at the thresholds | Benign alert rate of the test day at 0.5 | at the thresholds |
|---|---|---|---|---|---|---|---|---|---|---|
| web_attack | 23-02-2018 | 22-02-2018 | Brute Force -Web | 362 | 0.3895 | 0.3398 | 0.3425 | 0.3398 | 0.0611 | 0.0017 |
| web_attack | 23-02-2018 | 22-02-2018 | Brute Force -XSS | 151 | 0.7881 | 0.6225 | 0.7020 | 0.6225 | 0.0611 | 0.0017 |
| web_attack | 23-02-2018 | 22-02-2018 | SQL Injection | 53 | 0.6604 | 0.4340 | 0.4906 | 0.4340 | 0.0611 | 0.0017 |
| web_attack | 22-02-2018 | 23-02-2018 | Brute Force -Web | 249 | 0.6948 | 0.5502 | 0.5783 | 0.5502 | 0.0657 | 0.0042 |
| web_attack | 22-02-2018 | 23-02-2018 | Brute Force -XSS | 79 | 0.7215 | 0.6203 | 0.6456 | 0.6203 | 0.0657 | 0.0042 |
| web_attack | 22-02-2018 | 23-02-2018 | SQL Injection | 34 | 0.5882 | 0.5000 | 0.5000 | 0.5000 | 0.0657 | 0.0042 |
| dos | 16-02-2018 | 15-02-2018 | DoS attacks-Hulk | 461,912 | 0.8308 | 0.0010 | 0.3716 | 0.0010 | 0.0496 | 0.0473 |
| dos | 16-02-2018 | 15-02-2018 | DoS attacks-SlowHTTPTest | 139,890 | 1.0000 | 0.0000 | 0.0421 | 0.0000 | 0.0496 | 0.0473 |
| dos | 15-02-2018 | 16-02-2018 | DoS attacks-GoldenEye | 41,508 | 0.4079 | 0.0001 | 0.4059 | 0.0000 | 0.1325 | 0.0084 |
| dos | 15-02-2018 | 16-02-2018 | DoS attacks-Slowloris | 10,990 | 0.2955 | 0.0000 | 0.0000 | 0.0000 | 0.1325 | 0.0084 |
| ddos | 20-02-2018 | 21-02-2018 | DDoS attacks-LOIC-HTTP | 576,191 | 0.9687 | 0.0020 | 0.2577 | 0.0019 | 0.4136 | 0.0050 |
| ddos | 21-02-2018 | 20-02-2018 | DDOS attack-HOIC | 686,012 | 0.9985 | 0.0000 | 0.2904 | 0.0000 | 0.0007 | 0.0002 |
| ddos | 21-02-2018 | 20-02-2018 | DDOS attack-LOIC-UDP | 1,730 | 1.0000 | 1.0000 | 0.9942 | 0.9942 | 0.0007 | 0.0002 |
| infiltration | 01-03-2018 | 28-02-2018 | Infilteration | 93,063 | 0.2746 | 0.1824 | 0.0770 | 0.0048 | 0.2677 | 0.0520 |
| infiltration | 28-02-2018 | 01-03-2018 | Infilteration | 68,871 | 0.3226 | 0.2188 | 0.0830 | 0.0083 | 0.2845 | 0.0880 |

"Alerted" counts an alert for any attack class, "right class" an alert for the class of the row. In
the first case the agent reports an attack, with a wrong `attack_type`.

* **dos.** The model that has not seen 16-02 knows `dos` from GoldenEye and Slowloris. It takes
  333,149 of the 461,912 Hulk rows for `ddos` and 555 for `dos`. It takes 139,569 of the 139,890
  SlowHTTPTest rows for `brute_force`: they are copies of the FTP-BruteForce rows it was trained
  on. The model that has not seen 15-02 knows `dos` from Hulk and SlowHTTPTest. It takes 24,376 of
  the 41,508 GoldenEye rows for benign, 13,690 for `ddos` and 5 for `dos`, and 7,742 of the 10,990
  Slowloris rows for benign. The Isolation Forest flags 0.6318 of the Slowloris rows.
* **ddos.** The model that has not seen 21-02 knows `ddos` from LOIC-HTTP. It takes 667,596 of the
  686,012 HOIC rows for `dos` and gives 1,730 of the 1,730 LOIC-UDP rows their class. The model
  that has not seen 20-02 knows `ddos` from HOIC and LOIC-UDP. It takes 324,809 of the 576,191
  LOIC-HTTP rows for `infiltration`, 234,183 for `dos` and 1,146 for `ddos`.
* **web_attack.** The same kind of attack on the two days, and the only class with a recall that
  carries over in part: between 0.3398 and 0.6225 of the rows of a label are alerted with the right
  class. The counts are small: the largest label has 362 rows.
* **infiltration.** 67,033 of the 93,063 rows of 01-03 and 46,169 of the 68,871 rows of 28-02 are
  taken for benign.
* **Benign rows of the test day.** At 0.5 a day the model has not seen can raise very many alerts:
  0.4136 of the 7,372,557 benign rows of 20-02, 0.2677 on 01-03 and 0.1325 on 15-02. The thresholds
  bring this down to between 0.0002 and 0.0880.
* **The thresholds change from run to run.** In the nine models of this section the threshold of
  `brute_force` is between 0.5000 and 0.9259, that of `ddos` between 0.5270 and 0.9851 and that of
  `dos` between 0.5000 and 0.9883. The budget is 100 benign rows of the validation split, and
  whether it is spent on the benign copies of `brute_force` rows or on the benign rows taken for
  `dos` and `ddos` is a close choice that falls differently on different training rows.

What the rows of the class were taken for, and the anomaly path of the agent. The Isolation Forest
of each run is trained on the benign rows of the same nine days.

| Test day | Dataset label | Rows | Most likely class (four most common) | Flagged by the Isolation Forest | Classifier (thresholds) or Isolation Forest |
|---|---|---|---|---|---|
| 23-02-2018 | Brute Force -Web | 362 | benign 212, web_attack 124, dos 11, infiltration 10 | 0.3591 | 0.6906 |
| 23-02-2018 | Brute Force -XSS | 151 | web_attack 94, benign 31, botnet 13, dos 11 | 0.5033 | 0.7285 |
| 23-02-2018 | SQL Injection | 53 | web_attack 23, benign 15, infiltration 9, brute_force 3 | 0.0000 | 0.4906 |
| 22-02-2018 | Brute Force -Web | 249 | web_attack 137, benign 57, dos 27, infiltration 21 | 0.0000 | 0.5783 |
| 22-02-2018 | Brute Force -XSS | 79 | web_attack 49, benign 17, infiltration 9, dos 2 | 0.4684 | 0.6962 |
| 22-02-2018 | SQL Injection | 34 | web_attack 17, benign 12, infiltration 5 | 0.0000 | 0.5000 |
| 16-02-2018 | DoS attacks-Hulk | 461,912 | ddos 333,149, benign 70,149, botnet 32,043, infiltration 26,000 | 0.0000 | 0.3716 |
| 16-02-2018 | DoS attacks-SlowHTTPTest | 139,890 | brute_force 139,569, infiltration 321 | 0.0000 | 0.0421 |
| 15-02-2018 | DoS attacks-GoldenEye | 41,508 | benign 24,376, ddos 13,690, web_attack 3,352, infiltration 84 | 0.0016 | 0.4075 |
| 15-02-2018 | DoS attacks-Slowloris | 10,990 | benign 7,742, infiltration 3,248 | 0.6318 | 0.6318 |
| 20-02-2018 | DDoS attacks-LOIC-HTTP | 576,191 | infiltration 324,809, dos 234,183, benign 16,053, ddos 1,146 | 0.0000 | 0.2577 |
| 21-02-2018 | DDOS attack-HOIC | 686,012 | dos 667,596, botnet 17,967, benign 415, infiltration 33 | 0.0000 | 0.2904 |
| 21-02-2018 | DDOS attack-LOIC-UDP | 1,730 | ddos 1,730 | 0.0000 | 0.9942 |
| 01-03-2018 | Infilteration | 93,063 | benign 67,033, infiltration 17,047, brute_force 6,844, dos 1,761 | 0.0091 | 0.0857 |
| 28-02-2018 | Infilteration | 68,871 | benign 46,169, infiltration 15,084, brute_force 5,232, dos 1,699 | 0.0099 | 0.0929 |

The nine-day models, on their own test split (rows of the nine days they were trained on):

| Day left out | Rows fitted | Thresholds chosen | Benign alert rate on its own test split at 0.5 | at the thresholds |
|---|---|---|---|---|
| 23-02-2018 | 813,606 | dos 0.8774, ddos 0.9363, brute_force 0.5772, botnet 0.8097, web_attack 0.5000, infiltration 0.9924 | 0.1593 | 0.0052 |
| 22-02-2018 | 813,750 | dos 0.9169, ddos 0.5876, brute_force 0.8436, botnet 0.5000, web_attack 0.5000, infiltration 0.9806 | 0.1643 | 0.0053 |
| 16-02-2018 | 710,752 | dos 0.5000, ddos 0.9817, brute_force 0.9220, botnet 0.8653, web_attack 0.5000, infiltration 0.9823 | 0.1575 | 0.0057 |
| 15-02-2018 | 814,002 | dos 0.8732, ddos 0.5270, brute_force 0.8443, botnet 0.5000, web_attack 0.5000, infiltration 0.9958 | 0.1695 | 0.0063 |
| 20-02-2018 | 814,002 | dos 0.9855, ddos 0.5502, brute_force 0.9259, botnet 0.9098, web_attack 0.5548, infiltration 0.9958 | 0.2003 | 0.0053 |
| 21-02-2018 | 814,002 | dos 0.9883, ddos 0.9851, brute_force 0.5761, botnet 0.7449, web_attack 0.5824, infiltration 0.9944 | 0.1606 | 0.0060 |
| 01-03-2018 | 748,859 | dos 0.8910, ddos 0.8521, brute_force 0.5574, botnet 0.5248, web_attack 0.5792, infiltration 0.9808 | 0.0500 | 0.0065 |
| 28-02-2018 | 765,793 | dos 0.8932, ddos 0.7040, brute_force 0.5468, botnet 0.5000, web_attack 0.5000, infiltration 0.9953 | 0.0509 | 0.0054 |

### Benign alerts per capture day

`xgb-2026.11.5` and `iso-2026.11.5` on every benign row of every file (day in training), next to
the model that was trained without that day (day not in training). 14-02 and 02-03 were not left
out in this run.

| Capture day | Benign rows | Day in training: alerted at 0.5 | at the thresholds | flagged by the Isolation Forest | classifier (thresholds) or Isolation Forest | Day not in training: alerted at 0.5 | at the thresholds | classifier (thresholds) or Isolation Forest |
|---|---|---|---|---|---|---|---|---|
| 14-02-2018 | 667,626 | 0.0709 | 0.0019 | 0.0102 | 0.0121 | - | - | - |
| 15-02-2018 | 996,077 | 0.1139 | 0.0045 | 0.0126 | 0.0171 | 0.1325 | 0.0084 | 0.0211 |
| 16-02-2018 | 446,772 | 0.0042 | 0.0003 | 0.0000 | 0.0003 | 0.0496 | 0.0473 | 0.0473 |
| 20-02-2018 | 7,372,557 | 0.1914 | 0.0040 | 0.0101 | 0.0141 | 0.4136 | 0.0050 | 0.0168 |
| 21-02-2018 | 360,833 | 0.0012 | 0.0006 | 0.0008 | 0.0010 | 0.0007 | 0.0002 | 0.0010 |
| 22-02-2018 | 1,048,213 | 0.0659 | 0.0025 | 0.0107 | 0.0125 | 0.0657 | 0.0042 | 0.0141 |
| 23-02-2018 | 1,048,009 | 0.0661 | 0.0024 | 0.0112 | 0.0129 | 0.0611 | 0.0017 | 0.0130 |
| 28-02-2018 | 544,200 | 0.5217 | 0.0443 | 0.0133 | 0.0563 | 0.2845 | 0.0880 | 0.0992 |
| 01-03-2018 | 238,037 | 0.5348 | 0.0530 | 0.0158 | 0.0655 | 0.2677 | 0.0520 | 0.0667 |
| 02-03-2018 | 762,384 | 0.1275 | 0.0015 | 0.0100 | 0.0115 | - | - | - |

* **Day in training.** At the thresholds the classifier alerts fewer than 0.5% of the benign rows
  on eight of the ten days, and 0.0443 and 0.0530 on 28-02 and 01-03. On these two days 24,006 and
  12,600 benign rows are taken for `brute_force`, which is nearly all of the 24,122 and 12,610
  benign rows that alert. `brute_force` keeps its threshold of 0.5, and in the test split 174 of
  the 176 benign rows that alert as `brute_force` are exact copies of a `brute_force` training row.
* **At 0.5** more than half of the benign rows of 28-02 and 01-03 raise an alert (0.5217 and
  0.5348), and 0.1914 of those of 20-02, most of them as `infiltration`.
* **Day not in training.** At the thresholds the rate stays below 1% on 15-02, 20-02, 21-02, 22-02
  and 23-02. It is higher than with the day in training on 16-02 (0.0473 against 0.0003) and on
  28-02 (0.0880 against 0.0443).
* **Isolation Forest.** It flags between 0.0100 and 0.0158 of the benign rows on eight days, and
  0.0000 and 0.0008 on 16-02 and 21-02, whose benign traffic is unlike the other days. Classifier
  and Isolation Forest together report between 0.0003 and 0.0655 of the benign rows of a day.

Every attack row of every file with the final models (day in training):

| Capture day | Dataset label | Rows | Alerted at 0.5 | Right class at 0.5 | Alerted at the thresholds | Right class at the thresholds | Flagged by the Isolation Forest | Classifier (thresholds) or Isolation Forest |
|---|---|---|---|---|---|---|---|---|
| 14-02-2018 | FTP-BruteForce | 193,360 | 0.9987 | 0.9167 | 0.9167 | 0.9167 | 0.0000 | 0.9167 |
| 14-02-2018 | SSH-Bruteforce | 187,589 | 0.9798 | 0.9790 | 0.9790 | 0.9790 | 0.0000 | 0.9790 |
| 15-02-2018 | DoS attacks-GoldenEye | 41,508 | 0.9969 | 0.8438 | 0.7017 | 0.6687 | 0.0031 | 0.7017 |
| 15-02-2018 | DoS attacks-Slowloris | 10,990 | 0.9912 | 0.9892 | 0.9836 | 0.9836 | 0.6348 | 0.9836 |
| 16-02-2018 | DoS attacks-Hulk | 461,912 | 0.9616 | 0.6950 | 0.3364 | 0.3029 | 0.0000 | 0.3364 |
| 16-02-2018 | DoS attacks-SlowHTTPTest | 139,890 | 0.9965 | 0.4621 | 0.5344 | 0.0000 | 0.0000 | 0.5344 |
| 20-02-2018 | DDoS attacks-LOIC-HTTP | 576,191 | 0.9897 | 0.9797 | 0.8974 | 0.8969 | 0.0000 | 0.8974 |
| 21-02-2018 | DDOS attack-HOIC | 686,012 | 0.9829 | 0.6689 | 0.2612 | 0.2387 | 0.0000 | 0.2612 |
| 21-02-2018 | DDOS attack-LOIC-UDP | 1,730 | 1.0000 | 1.0000 | 0.9931 | 0.9931 | 0.0000 | 0.9931 |
| 22-02-2018 | Brute Force -Web | 249 | 0.6988 | 0.5743 | 0.5863 | 0.5743 | 0.0000 | 0.5863 |
| 22-02-2018 | Brute Force -XSS | 79 | 0.8228 | 0.7848 | 0.8101 | 0.7848 | 0.4684 | 0.8101 |
| 22-02-2018 | SQL Injection | 34 | 0.6765 | 0.6765 | 0.6765 | 0.6765 | 0.0000 | 0.6765 |
| 23-02-2018 | Brute Force -Web | 362 | 0.6878 | 0.6464 | 0.6492 | 0.6436 | 0.3481 | 0.7017 |
| 23-02-2018 | Brute Force -XSS | 151 | 0.8609 | 0.7086 | 0.7748 | 0.7086 | 0.5033 | 0.7881 |
| 23-02-2018 | SQL Injection | 53 | 0.6604 | 0.5849 | 0.5660 | 0.5660 | 0.0000 | 0.5660 |
| 28-02-2018 | Infilteration | 68,871 | 0.6038 | 0.5104 | 0.0741 | 0.0010 | 0.0090 | 0.0831 |
| 01-03-2018 | Infilteration | 93,063 | 0.6809 | 0.5919 | 0.0733 | 0.0021 | 0.0086 | 0.0816 |
| 02-03-2018 | Bot | 286,191 | 0.9921 | 0.9869 | 0.9484 | 0.9484 | 0.0000 | 0.9484 |

### Isolation Forest

`iso-2026.11.5`: 160,000 benign training rows, threshold 0.6263 (the score that 1% of the benign
test rows exceed). It flags 0.0040 of the attack rows of the test split.

| Dataset label | Test rows | Flagged | Share |
|---|---|---|---|
| Benign | 40,000 | 400 | 0.0100 |
| Bot | 40,000 | 0 | 0.0000 |
| Brute Force -Web | 122 | 32 | 0.2623 |
| Brute Force -XSS | 46 | 22 | 0.4783 |
| DDOS attack-HOIC | 21,663 | 0 | 0.0000 |
| DDOS attack-LOIC-UDP | 59 | 0 | 0.0000 |
| DDoS attacks-LOIC-HTTP | 18,279 | 0 | 0.0000 |
| DoS attacks-GoldenEye | 2,563 | 9 | 0.0035 |
| DoS attacks-Hulk | 28,240 | 0 | 0.0000 |
| DoS attacks-SlowHTTPTest | 8,515 | 0 | 0.0000 |
| DoS attacks-Slowloris | 682 | 427 | 0.6261 |
| FTP-BruteForce | 20,309 | 0 | 0.0000 |
| Infilteration | 32,387 | 288 | 0.0089 |
| SQL Injection | 17 | 0 | 0.0000 |
| SSH-Bruteforce | 19,691 | 0 | 0.0000 |

As before it reports `DoS attacks-Slowloris` and the web attack labels to some degree and nothing
else. By construction it also flags 1% of the benign rows; these alerts have a confidence of at
most 0.69 and are `ALERT_ONLY`.

### Replay check

The check that decides on activation: 500 `Benign` rows and 500 attack rows from each of two
capture days, drawn with `scripts/replay_pcap.py --sample 500 --seed 42`. The same rows were scored
with the decision code of the agent (`Detector.score`) and the two pairs of models, without
changing the running system.

| Rows (seed 42) | Flows | With an alert, `xgb-2026.11.5` / `iso-2026.11.5` | classifier | Isolation Forest | With an alert, `xgb-2026.11.2` / `iso-2026.11.2` (active) | classifier | Isolation Forest |
|---|---|---|---|---|---|---|---|
| 20-02 Benign | 500 | 6 | 2 | 4 | 9 | 5 | 4 |
| 20-02 DDoS attacks-LOIC-HTTP | 500 | 445 | 445 | 0 | 0 | 0 | 0 |
| 02-03 Benign | 500 | 10 | 2 | 8 | 12 | 5 | 7 |
| 02-03 Bot | 500 | 479 | 479 | 0 | 0 | 0 | 0 |
| all benign flows | 1,000 | 16 | 4 | 12 | 21 | 10 | 11 |
| all attack flows | 1,000 | 924 | 924 | 0 | 0 | 0 | 0 |

* With the ten-day models 16 of the 1,000 benign flows raise an alert (1.6%): 4 from the classifier
  (0.4%) and 12 from the Isolation Forest (1.2%). 924 of the 1,000 attack flows raise an alert, all
  from the classifier and all with the right class.
* The limit for activation was a benign alert rate of 1% on the replay. With every alert counted
  the rate is 1.6%, so the models were **not activated**. The classifier alone stays below the
  limit; the Isolation Forest alone flags about 1% of the benign flows by construction.
* The active models give 21 benign alerts on the same rows (2.1%) and no alert for the attack rows,
  which are of classes `xgb-2026.11.2` was not trained on.
* The 500 benign rows of 20-02-2018 were also replayed through the running agent (active models).
  It raised the same 9 alerts as the in-process scoring, and the alerts carry the addresses of the
  CSV rows. No replay through the running agent was made with the ten-day models, because they were
  not activated.

### What is weak and what is still missing

* **Weak: `web_attack`.** 928 rows in ten days; about two thirds are alerted on the same days and
  about half on an unseen day.
* **Weak: `infiltration`.** Not detected. A large share of its rows are copies of benign rows, and
  at 0.5 the class is the source of most false alerts.
* **Weak: `dos` and `ddos` across days and at the thresholds.** A row of an unseen day is not given
  its class, and at the thresholds less than half of the Hulk and HOIC rows raise an alert even on
  the days in training.
* **Weak: an attack class that was not in training.** Mostly missed (five-day run). The run was not
  repeated on ten days.
* **The benign alert rate is not under control on every day.** The thresholds hold it near 0.5% on
  the test split and on eight days. On 28-02-2018 and 01-03-2018 it is 0.0443 and 0.0530 with the
  day in training, and on 16-02-2018 it is 0.0473 when the day is not in training. The Isolation
  Forest adds about 1% of the benign flows as `ALERT_ONLY` anomaly alerts.
* **Not measurable with this dataset:** recall on `brute_force` and `botnet` on another day.
* **Not measured:** anything on the lab testbed.
* **Not tried in this run:** leaving the infiltration class out, giving `DoS attacks-SlowHTTPTest`
  the class of `FTP-BruteForce`, one class for `dos` and `ddos`, and a larger share of benign rows
  in training. Each follows from a finding above; none has a measured result yet.

### How to reproduce

```
python ml/prepare_dataset.py --as-dataset
python ml/train_xgboost.py --version xgb-2026.11.5
python ml/train_isoforest.py --version iso-2026.11.5
python ml/evaluate.py --model ml/models/xgb-2026.11.5
python ml/evaluate.py --model ml/models/iso-2026.11.5
```

A model on a day it has not seen, for example 16-02-2018:

```
python ml/prepare_dataset.py --exclude-files "Friday-16-02*" --as-dataset
python ml/train_xgboost.py --version xgb-lodo-16-02
python ml/train_isoforest.py --version iso-lodo-16-02
python ml/evaluate.py --model ml/models/xgb-lodo-16-02 --csv ml/data/cse-cic-ids2018/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv --anomaly-model ml/models/iso-lodo-16-02
```

The final models on every row of a file:

```
python ml/evaluate.py --model ml/models/xgb-2026.11.5 --csv ml/data/cse-cic-ids2018/Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv --anomaly-model ml/models/iso-2026.11.5
```

The rows of the replay check:

```
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv --label-filter Benign --sample 500 --seed 42
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv --label-filter "DDoS attacks-LOIC-HTTP" --sample 500 --seed 42
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv --label-filter Benign --sample 500 --seed 42
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Friday-02-03-2018_TrafficForML_CICFlowMeter.csv --label-filter Bot --sample 500 --seed 42
```

Run the first block last, so that the processed split on disk is the one of `xgb-2026.11.5`. No
file is loaded whole; a preparation of the ten files took between three and eleven minutes on the
machine used here, and a second preparation gave exactly the same split. The counts of identical
rows across classes, the benign alerts by class and the single threshold on the probability of not
benign were computed by hand from the same model and split. The commands of the earlier sections
were brought up to date: they name the files of that time with `--files` and train with
`--validation-size 0`. Since the final model, every preparation command of this and the earlier
sections also carries `--as-dataset`: it turns off the class configuration that
`prepare_dataset.py` now applies by default ("Final 7th-semester model (cleaned classes)").

## Final 7th-semester model (cleaned classes)

Recorded on 2026-11-22. Every number below was measured; nothing is estimated. This is the last
data run of the semester. The classes of the classifier were cleaned to answer the three problems
of the dataset (next section, "Dataset problems found"). `ml/prepare_dataset.py` now has a class
configuration of five settings, each with a flag that turns it off (`ml/README.md`):

| | Setting | Flag that turns it off |
|---|---|---|
| a | `ddos` is merged into `dos`. `ddos` stays in the alert format; the correlation agent is to set it at the incident level, when many sources hit one target. | `--keep-ddos` |
| b | The label `DoS attacks-SlowHTTPTest` is left out of training and of the recall tables. | `--keep-slowhttptest` |
| c | The class `infiltration` is left out of the classifier. | `--keep-infiltration` |
| d | The same number of benign rows from each of the ten days. | `--pooled-benign` |
| e | In the training split, rows whose feature vector occurs under more than one class are not used to fit the model. Validation and test rows are not touched. | `--keep-conflicts` in this run. Since the result below the setting is off by default and `--drop-conflicts` turns it on. |

`xgb-2026.11.6` and `iso-2026.11.6` are trained with all five settings. The protocol is the one of
"Ten capture days", so the numbers compare directly.

**Result.** `xgb-2026.11.6` fails the acceptance check: the classifier alerts on 69.1% of the
attack flows, and at least 85% were required. The benign condition holds (0.53%, limit 1%). Setting
e is the reason. The same configuration without it, trained as `xgb-2026.11.6b`, passes the check
(0.47% and 86.6%). By the rule set for this run the failed check first activated `xgb-2026.11.4`
and `iso-2026.11.4`. After the results were reviewed, `xgb-2026.11.6b` and `iso-2026.11.6b` were
activated in their place and setting e was switched off by default. **`xgb-2026.11.6b` and
`iso-2026.11.6b` are the active models.**

### Summary

|  | `xgb-2026.11.4` | `xgb-2026.11.5` | `xgb-2026.11.6` | `xgb-2026.11.6b` (11.6 without setting e) |
|---|---|---|---|---|
| Capture days | 5 | 10 | 10 | 10 |
| Classes of the classifier | benign + dos, ddos, brute_force, botnet, web_attack | benign + dos, ddos, brute_force, botnet, web_attack, infiltration | benign + dos (with ddos), brute_force, botnet, web_attack | as `xgb-2026.11.6` |
| Alert rule | 0.5 for every class | threshold per class | threshold per class | threshold per class |
| Test rows (own test split) | 170,572 | 232,573 | 160,186 | 160,186 |
| Accuracy, most likely class | 0.9878 | 0.8081 | 0.8625 | 0.9820 |
| Benign test rows that raise an alert: at 0.5 -> at the thresholds | 0.0123 | 0.1651 -> 0.0062 | 0.0214 -> 0.0058 | 0.0268 -> 0.0055 |
| Recall of `dos`: at 0.5 -> at the thresholds | 0.9955 | 0.6577 -> 0.2731 | 0.9914 -> 0.8586 | 0.9653 -> 0.7850 |
| Recall of `ddos`: at 0.5 -> at the thresholds | 0.9713 | 0.8150 -> 0.5402 | one class with dos | one class with dos |
| Recall of `brute_force`: at 0.5 -> at the thresholds | 0.9970 | 0.9469 -> 0.9469 | 0.9806 -> 0.0000 | 0.9964 -> 0.6693 |
| Recall of `botnet`: at 0.5 -> at the thresholds | 0.9936 | 0.9872 -> 0.9493 | 0.5004 -> 0.5004 | 0.9947 -> 0.9804 |
| Recall of `web_attack`: at 0.5 -> at the thresholds | 0.6438 | 0.6324 -> 0.6324 | 0.6000 -> 0.5568 | 0.6108 -> 0.6000 |
| Recall of `infiltration`: at 0.5 -> at the thresholds | not in the model | 0.5374 -> 0.0016 | left out | left out |
| Acceptance check: benign flows alerted by the classifier (limit 1%) | 1.40% (21 of 1,500) | 0.27% (4 of 1,500) | 0.53% (8 of 1,500) | 0.47% (7 of 1,500) |
| Acceptance check: attack flows alerted by the classifier (at least 85%) | 74.7% (1,120 of 1,500) | 72.7% (1,090 of 1,500) | 69.1% (1,036 of 1,500) | 86.6% (1,299 of 1,500) |
| Acceptance check | fail | fail | fail | pass |

How to read the table:

* Each model is measured on its own test split, which holds rows of the days and classes it was
  trained on. The splits differ, so the rows of one column are not the rows of another.
* Recall counts the rows that raise an alert for their own class. `xgb-2026.11.4` has no
  thresholds: its alert rule is a probability of 0.5.
* The acceptance check is the only part with the same rows for every model: 500 `Benign` and 500
  attack rows from each of 16-02, 20-02 and 02-03, drawn with seed 42 ("Acceptance check" below).

What the table says, plainly:

* **Merging dos and ddos works.** At 0.5 the recall of `dos` is 0.9914 in `xgb-2026.11.6` and
  0.9653 in `xgb-2026.11.6b`, against 0.6577 for `dos` and 0.8150 for `ddos` in `xgb-2026.11.5`.
* **Leaving the conflicting rows out of training (setting e) does harm.** In `xgb-2026.11.6` the
  recall of `botnet` is 0.5004 and the threshold of `brute_force` is 1.0000, which switches the
  class off: its recall at the thresholds is 0.0000. Without setting e (`xgb-2026.11.6b`) the two
  are 0.9804 and 0.6693.
* **The benign alert rate is within reach of the target.** At the thresholds 0.0058 of the benign
  test rows raise an alert in `xgb-2026.11.6` and 0.0055 in `xgb-2026.11.6b`; the thresholds are
  chosen for 0.5% on the validation split.
* **The thresholds still cost recall.** In `xgb-2026.11.6b` `dos` falls from 0.9653 to 0.7850 and
  `brute_force` from 0.9964 to 0.6693.
* **`web_attack` stays weak** in every model: between 0.5568 and 0.6438 of a few hundred rows.
* **On a day the model has not seen, the merged class is recognised at 0.5 and unevenly at the
  thresholds.** A flood of the dos family on a day that was left out is given its class for between
  0.7236 and 0.9996 of its rows at 0.5 (Hulk, HOIC, LOIC-HTTP); with two classes it was at most
  0.0020. At the thresholds it is between 0.0023 and 0.6277. Web attacks stay at about half
  ("Cross-day tests" below).

### The class configuration and what it did

Rows per dataset label with the five settings on. "Marked as conflicting" counts the training rows
whose feature vector also occurs under another class in the training split (setting e).

| Dataset label | Class in training | Rows in the ten files | Rows kept | Training rows | Marked as conflicting | Share |
|---|---|---|---|---|---|---|
| Benign | benign | 13,484,708 | 200,000 | 160,000 | 15,117 | 0.0945 |
| Bot | botnet | 286,191 | 200,000 | 160,000 | 79,810 | 0.4988 |
| Brute Force -Web | web_attack | 611 | 611 | 489 | 149 | 0.3047 |
| Brute Force -XSS | web_attack | 230 | 230 | 184 | 46 | 0.2500 |
| DDOS attack-HOIC | dos | 686,012 | 77,218 | 61,774 | 5,736 | 0.0929 |
| DDOS attack-LOIC-UDP | dos | 1,730 | 185 | 148 | 0 | 0.0000 |
| DDoS attacks-LOIC-HTTP | dos | 576,191 | 64,601 | 51,681 | 1 | 0.0000 |
| DoS attacks-GoldenEye | dos | 41,508 | 4,689 | 3,751 | 0 | 0.0000 |
| DoS attacks-Hulk | dos | 461,912 | 52,065 | 41,652 | 7,062 | 0.1695 |
| DoS attacks-Slowloris | dos | 10,990 | 1,242 | 993 | 9 | 0.0091 |
| FTP-BruteForce | brute_force | 193,360 | 101,341 | 81,073 | 80,597 | 0.9941 |
| SQL Injection | web_attack | 87 | 87 | 70 | 23 | 0.3286 |
| SSH-Bruteforce | brute_force | 187,589 | 98,659 | 78,927 | 39,066 | 0.4950 |
| all |  | 15,931,119 | 800,928 | 640,742 | 227,616 | 0.3552 |

* **a. One class for dos and ddos.** 1,778,343 rows of six labels share the cap of 200,000. In the
  test split of `xgb-2026.11.6` 39,658 of the 40,001 dos rows are given their class. In
  `xgb-2026.11.5` 6,780 dos rows were taken for `ddos` and 6,531 ddos rows for `dos`.
* **b. `DoS attacks-SlowHTTPTest` left out.** 139,890 rows. The final model takes 139,889 of them
  for `brute_force`, the class of the `FTP-BruteForce` rows they are copies of. 1.0000 of them
  raise an alert at 0.5. At the thresholds it is 0.0000 for `xgb-2026.11.6` and 0.0354 for
  `xgb-2026.11.6b`. Of the `FTP-BruteForce` rows of 14-02 it is 0.0000 and 0.3844.
* **c. `infiltration` left out.** 161,934 rows. The classifier of `xgb-2026.11.6` alerts on 0.0079
  of the `Infilteration` rows of 28-02 and 0.0052 of those of 01-03 at the thresholds (0.0933 and
  0.0895 at 0.5). The Isolation Forest flags 0.0101 and 0.0093. Together they report 0.0180 and
  0.0145 of these rows, about what they report of the benign rows of the same days (0.0198 and
  0.0194). For `xgb-2026.11.6b` the classifier alerts on 0.0175 and 0.0121 of them. Infiltration is
  not detected; the gain is on the benign side: with the class in the model, `xgb-2026.11.5`
  alerted on 0.0443 and 0.0530 of the benign rows of these two days, and `xgb-2026.11.6` alerts on
  0.0068 and 0.0033.
* **d. Benign rows per day.** 20,000 benign rows from each of the ten files. Before, one sample was
  drawn over all files, and 7,372,557 of the 13,484,708 benign rows are in the 20-02 file.
* **e. Conflicting training rows left out.** 227,616 of the 640,742 training rows are marked
  (0.3552): 0.9941 of the `FTP-BruteForce` rows, 0.4988 of the `Bot` rows, 0.4950 of the
  `SSH-Bruteforce` rows and 0.0945 of the benign rows. 199,194 of them were in the part the model
  is fitted on and were left out; the others are validation rows and stay. The model is fitted on
  361,455 rows.

  Leaving these rows out does not make the model silent on their feature vectors. It has seen no
  row with such a vector and gives it a class all the same:

  * 0.4990 of the `Bot` test rows are copies of a row that was left out. 19,982 of the 40,000 `Bot`
    test rows are taken for `dos`.
  * 0.9940 of the `FTP-BruteForce` test rows are copies of a row that was left out. They are still
    given `brute_force` (1.0000). Benign rows with these feature vectors were left out of the
    fitting as well, so the model has no benign example of them, and it takes 446 of the 40,000
    benign test rows for `brute_force`. The threshold chosen for `brute_force` is 1.0000: to keep
    the benign alerts within the budget it has to lie above benign validation rows that are taken
    for `brute_force` with a probability of 0.9999 or more. No `FTP-BruteForce` test row and 0.0001
    of the `SSH-Bruteforce` test rows raise an alert at it.

  A row with conflicting labels carries information after all: how often the vector is one class
  and how often the other. With these rows in the training split (`xgb-2026.11.6b`) the model keeps
  that information, and `botnet` and `brute_force` stay usable.

### `xgb-2026.11.6`

800,928 of the 15,931,119 rows that remain after settings b and c are kept by the cap of 200,000
rows per class: 640,742 training rows and 160,186 test rows. 80,093 of the training rows are the
validation split. Accuracy 0.8625, macro F1 0.8275. In this table and in the confusion matrix the
class of a row is its most likely class; no threshold is applied.

| Class | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| benign | 0.9707 | 0.9786 | 0.9746 | 40,000 |
| dos | 0.6604 | 0.9914 | 0.7928 | 40,001 |
| brute_force | 0.9888 | 0.9806 | 0.9847 | 40,000 |
| botnet | 1.0000 | 0.5004 | 0.6670 | 40,000 |
| web_attack | 0.8952 | 0.6000 | 0.7184 | 185 |

Confusion matrix, rows true and columns predicted:

| True / predicted | benign | dos | brute_force | botnet | web_attack |
|---|---|---|---|---|---|
| benign | 39,144 | 398 | 446 | 0 | 12 |
| dos | 342 | 39,658 | 0 | 0 | 1 |
| brute_force | 774 | 1 | 39,225 | 0 | 0 |
| botnet | 2 | 19,982 | 0 | 20,016 | 0 |
| web_attack | 63 | 11 | 0 | 0 | 111 |

Per dataset label. "Identical to a fitted training row" is the share of the test rows of the label
that are a copy of a training row the model could be fitted on; "copy of a training row that was
left out" is the share that are a copy of a row marked as conflicting.

| Dataset label | Test rows | Given its class | Recall | Alerted at 0.5 | Alerted at the thresholds | Alerted with its class at the thresholds | Identical to a fitted training row | Copy of a training row that was left out |
|---|---|---|---|---|---|---|---|---|
| Benign | 40,000 | 39,144 | 0.9786 | 0.0214 | 0.0058 | - | 0.0944 | 0.0910 |
| Bot | 40,000 | 20,016 | 0.5004 | 1.0000 | 0.5022 | 0.5004 | 0.0005 | 0.4990 |
| Brute Force -Web | 122 | 69 | 0.5656 | 0.6230 | 0.5492 | 0.5082 | 0.0328 | 0.3197 |
| Brute Force -XSS | 46 | 32 | 0.6957 | 0.7826 | 0.6739 | 0.6739 | 0.0000 | 0.2174 |
| DDOS attack-HOIC | 15,444 | 15,436 | 0.9995 | 0.9995 | 0.9182 | 0.9181 | 0.5774 | 0.0956 |
| DDOS attack-LOIC-UDP | 37 | 37 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0000 |
| DDoS attacks-LOIC-HTTP | 12,920 | 12,825 | 0.9926 | 0.9926 | 0.8817 | 0.8817 | 0.0013 | 0.0001 |
| DoS attacks-GoldenEye | 938 | 936 | 0.9979 | 0.9979 | 0.9190 | 0.9190 | 0.0011 | 0.0000 |
| DoS attacks-Hulk | 10,413 | 10,176 | 0.9772 | 0.9772 | 0.7373 | 0.7373 | 0.4490 | 0.1653 |
| DoS attacks-Slowloris | 249 | 248 | 0.9960 | 0.9960 | 0.7871 | 0.7871 | 0.1205 | 0.0000 |
| FTP-BruteForce | 20,268 | 20,268 | 1.0000 | 1.0000 | 0.0000 | 0.0000 | 0.0059 | 0.9940 |
| SQL Injection | 17 | 10 | 0.5882 | 0.5882 | 0.5882 | 0.5882 | 0.0000 | 0.3529 |
| SSH-Bruteforce | 19,732 | 18,957 | 0.9607 | 0.9608 | 0.0001 | 0.0000 | 0.0026 | 0.4968 |

Features by gain (the trees split on 53 of the 72 features):

| Feature | Share of total gain | Splits | Distinct thresholds |
|---|---|---|---|
| TotLen Fwd Pkts | 0.1865 | 711 | 45 |
| Fwd Act Data Pkts | 0.1688 | 361 | 23 |
| Fwd IAT Min | 0.0926 | 1,799 | 163 |
| Fwd Pkt Len Mean | 0.0722 | 489 | 52 |
| Bwd Pkts/s | 0.0719 | 740 | 66 |
| Bwd Pkt Len Std | 0.0622 | 403 | 35 |
| Pkt Size Avg | 0.0602 | 234 | 37 |
| TotLen Bwd Pkts | 0.0345 | 582 | 34 |
| Flow Byts/s | 0.0330 | 785 | 94 |
| Fwd Pkts/s | 0.0309 | 2,041 | 134 |

Shuffle test, with the alert rule at the chosen thresholds:

| Shuffled feature | Accuracy | Attack rows alerted | Change | Benign rows alerted | Change |
|---|---|---|---|---|---|
| none | 0.8625 | 0.4538 | +0.0000 | 0.0058 | +0.0000 |
| TotLen Fwd Pkts | 0.8104 | 0.3694 | -0.0844 | 0.0037 | -0.0021 |
| Fwd Act Data Pkts | 0.8621 | 0.4489 | -0.0049 | 0.0056 | -0.0002 |
| Fwd IAT Min | 0.8434 | 0.3895 | -0.0643 | 0.0037 | -0.0022 |
| Fwd Pkt Len Mean | 0.8595 | 0.4444 | -0.0094 | 0.0052 | -0.0006 |
| Bwd Pkts/s | 0.7164 | 0.3397 | -0.1142 | 0.0023 | -0.0035 |

Shortcut check per class. No class is detected through a single feature with one or two thresholds.

| Class | Test rows | Features with the most gain: share (distinct thresholds) | Features used | Rows alerted | Rows alerted, top feature shuffled | Single rule |
|---|---|---|---|---|---|---|
| dos | 40,001 | TotLen Fwd Pkts 0.6077 (16); Bwd Pkt Len Std 0.1256 (9); Fwd IAT Tot 0.0785 (51) | 51 | 0.8586 | 0.6059 | no |
| brute_force | 40,000 | Fwd Act Data Pkts 0.9559 (3); Flow Duration 0.0184 (10); Bwd Pkts/s 0.0131 (17) | 34 | 0.0000 | 0.0000 | no |
| botnet | 40,000 | Fwd Pkt Len Mean 0.2852 (12); Bwd Pkts/s 0.2699 (4); Pkt Size Avg 0.2463 (11) | 46 | 0.5022 | 0.5022 | no |
| web_attack | 185 | Fwd Act Data Pkts 0.3887 (5); Fwd Pkt Len Min 0.1171 (1); Flow Duration 0.0984 (24) | 45 | 0.5838 | 0.5676 | no |

### Operating point

Thresholds per class from the validation split, for at most 0.5% of the benign validation rows
alerting. Recall counts the rows that raise an alert for their own class.

| Class | Threshold | Test rows | Recall at 0.5 | Recall at the threshold | Rows alerted at 0.5 | Rows alerted at the threshold |
|---|---|---|---|---|---|---|
| dos | 0.9970 | 40,001 | 0.9914 | 0.8586 | 0.9914 | 0.8586 |
| brute_force | 1.0000 | 40,000 | 0.9806 | 0.0000 | 0.9807 | 0.0000 |
| botnet | 0.6514 | 40,000 | 0.5004 | 0.5004 | 1.0000 | 0.5022 |
| web_attack | 0.5764 | 185 | 0.6000 | 0.5568 | 0.6595 | 0.5838 |

| Benign rows | Rows | Alerted at 0.5 | Share | Alerted at the thresholds | Share |
|---|---|---|---|---|---|
| validation split (thresholds chosen here) | 20,000 | 397 | 0.0198 | 100 | 0.0050 |
| test split | 40,000 | 856 | 0.0214 | 233 | 0.0058 |

The same for `xgb-2026.11.6b`, the configuration without setting e:

| Class | Threshold | Test rows | Recall at 0.5 | Recall at the threshold | Rows alerted at 0.5 | Rows alerted at the threshold |
|---|---|---|---|---|---|---|
| dos | 0.9877 | 40,001 | 0.9653 | 0.7850 | 0.9917 | 0.8046 |
| brute_force | 0.9821 | 40,000 | 0.9964 | 0.6693 | 0.9964 | 0.6693 |
| botnet | 0.8388 | 40,000 | 0.9947 | 0.9804 | 0.9997 | 0.9805 |
| web_attack | 0.5352 | 185 | 0.6108 | 0.6000 | 0.6703 | 0.6162 |

| Benign rows | Rows | Alerted at 0.5 | Share | Alerted at the thresholds | Share |
|---|---|---|---|---|---|
| validation split (thresholds chosen here) | 20,000 | 486 | 0.0243 | 100 | 0.0050 |
| test split | 40,000 | 1,073 | 0.0268 | 221 | 0.0055 |

### Cross-day tests

One capture day is left out of training in turn: 15-02, 16-02, 20-02 and 21-02 for the dos family,
22-02 and 23-02 for web attacks. The model is trained on the other nine days and scores every row
of the day it has not seen. "Alerted" counts an alert of the classifier for any attack class,
"right class" an alert for the class of the row. The last three columns are the figures of the same
test in "Ten capture days", where dos and ddos were two classes.

| Day left out | Dataset label | Rows | Alerted at 0.5 (any class) | Right class at 0.5 | Alerted at the thresholds (any class) | Right class at the thresholds | Benign alert rate of the day at the thresholds | `xgb-2026.11.5` protocol: alerted at the thresholds | right class | benign alert rate |
|---|---|---|---|---|---|---|---|---|---|---|
| 15-02-2018 | DoS attacks-GoldenEye | 41,508 | 0.3344 | 0.3300 | 0.0891 | 0.0881 | 0.0089 | 0.4059 | 0.0000 | 0.0084 |
| 15-02-2018 | DoS attacks-Slowloris | 10,990 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0089 | 0.0000 | 0.0000 | 0.0084 |
| 16-02-2018 | DoS attacks-Hulk | 461,912 | 0.7777 | 0.7236 | 0.4498 | 0.3981 | 0.0020 | 0.3716 | 0.0010 | 0.0473 |
| 20-02-2018 | DDoS attacks-LOIC-HTTP | 576,191 | 0.9345 | 0.9345 | 0.0023 | 0.0023 | 0.0040 | 0.2577 | 0.0019 | 0.0050 |
| 21-02-2018 | DDOS attack-HOIC | 686,012 | 0.9996 | 0.9996 | 0.6277 | 0.6277 | 0.1038 | 0.2904 | 0.0000 | 0.0002 |
| 21-02-2018 | DDOS attack-LOIC-UDP | 1,730 | 1.0000 | 1.0000 | 0.9757 | 0.9757 | 0.1038 | 0.9942 | 0.9942 | 0.0002 |
| 22-02-2018 | Brute Force -Web | 249 | 0.6787 | 0.5422 | 0.6225 | 0.5382 | 0.0068 | 0.5783 | 0.5502 | 0.0042 |
| 22-02-2018 | Brute Force -XSS | 79 | 0.7722 | 0.6962 | 0.6709 | 0.6456 | 0.0068 | 0.6456 | 0.6203 | 0.0042 |
| 22-02-2018 | SQL Injection | 34 | 0.5882 | 0.5882 | 0.5882 | 0.5882 | 0.0068 | 0.5000 | 0.5000 | 0.0042 |
| 23-02-2018 | Brute Force -Web | 362 | 0.3840 | 0.3398 | 0.3674 | 0.3398 | 0.0069 | 0.3425 | 0.3398 | 0.0017 |
| 23-02-2018 | Brute Force -XSS | 151 | 0.7815 | 0.6225 | 0.6887 | 0.6225 | 0.0069 | 0.7020 | 0.6225 | 0.0017 |
| 23-02-2018 | SQL Injection | 53 | 0.5849 | 0.4717 | 0.5283 | 0.4717 | 0.0069 | 0.4906 | 0.4340 | 0.0017 |

* **dos family, right class.** With one class for dos and ddos, a row of the family on an unseen
  day can be given its class. At 0.5 it is 0.7236 of the Hulk rows, 0.9996 of the HOIC rows, 0.9345
  of the LOIC-HTTP rows, 0.3300 of the GoldenEye rows and 0.0000 of the Slowloris rows. With two
  classes these rows were alerted under the wrong class or not at all (right class between 0.0000
  and 0.0020 at 0.5).
* **dos family, at the thresholds.** Fewer rows pass the thresholds: 0.4498 of the Hulk rows,
  0.6277 of the HOIC rows, 0.0023 of the LOIC-HTTP rows, 0.0891 of the GoldenEye rows and 0.0000 of
  the Slowloris rows. Hulk and HOIC share most of their feature vectors ("Dataset problems found");
  GoldenEye and Slowloris have no second day of their kind, and the Isolation Forest is the one
  that reports Slowloris (0.6377).
* **`DDOS attack-LOIC-UDP`**: 0.9757 of its 1,730 rows are alerted at the thresholds.
* **web_attack.** Between 0.3398 and 0.6456 of the rows of a label are alerted with the right class
  at the thresholds, against 0.3398 to 0.6225 in the ten-day run. The counts are a few hundred
  rows.
* **Benign rows of the day left out.** At the thresholds between 0.0020 and 0.1038 of the benign
  rows of the day raise an alert of the classifier (15-02 0.0089, 16-02 0.0020, 20-02 0.0040, 21-02
  0.1038, 22-02 0.0068 and 23-02 0.0069). In the ten-day run the same six days gave between 0.0002
  and 0.0473.
* **`DoS attacks-SlowHTTPTest` on 16-02**, a label the models were not trained on: the model
  without 16-02 takes 126,435 of its 139,890 rows for `brute_force`.

What the rows were taken for, and the Isolation Forest of each run (trained on the benign rows of
the same nine days):

| Day left out | Dataset label | Rows | Most likely class (four most common) | Flagged by the Isolation Forest | Classifier (thresholds) or Isolation Forest | Label in training |
|---|---|---|---|---|---|---|
| 15-02-2018 | DoS attacks-GoldenEye | 41,508 | benign 27,554, dos 13,697, web_attack 257 | 0.0018 | 0.0909 | yes |
| 15-02-2018 | DoS attacks-Slowloris | 10,990 | benign 10,990 | 0.6377 | 0.6377 | yes |
| 16-02-2018 | DoS attacks-Hulk | 461,912 | dos 336,197, benign 100,609, botnet 23,501, brute_force 1,238 | 0.0000 | 0.4498 | yes |
| 16-02-2018 | DoS attacks-SlowHTTPTest | 139,890 | brute_force 126,435, benign 13,455 | 0.0000 | 0.0000 | no |
| 20-02-2018 | DDoS attacks-LOIC-HTTP | 576,191 | dos 538,473, benign 37,718 | 0.0000 | 0.0023 | yes |
| 21-02-2018 | DDOS attack-HOIC | 686,012 | dos 685,713, benign 299 | 0.0000 | 0.6277 | yes |
| 21-02-2018 | DDOS attack-LOIC-UDP | 1,730 | dos 1,730 | 0.0000 | 0.9757 | yes |
| 22-02-2018 | Brute Force -Web | 249 | web_attack 135, benign 80, dos 34 | 0.2651 | 0.6265 | yes |
| 22-02-2018 | Brute Force -XSS | 79 | web_attack 55, benign 17, dos 7 | 0.4684 | 0.7215 | yes |
| 22-02-2018 | SQL Injection | 34 | web_attack 20, benign 14 | 0.0000 | 0.5882 | yes |
| 23-02-2018 | Brute Force -Web | 362 | benign 223, web_attack 123, dos 16 | 0.3481 | 0.7155 | yes |
| 23-02-2018 | Brute Force -XSS | 151 | web_attack 95, benign 32, dos 24 | 0.5033 | 0.7152 | yes |
| 23-02-2018 | SQL Injection | 53 | web_attack 25, benign 22, brute_force 3, dos 3 | 0.0000 | 0.5283 | yes |

The thresholds of the six models and the benign rows of the day that was left out:

| Day left out | Thresholds chosen | Benign rows of the day | Alerted at 0.5 | Alerted at the thresholds | Flagged by the Isolation Forest |
|---|---|---|---|---|---|
| 15-02-2018 | dos 0.9978, brute_force 1.0000, botnet 0.5000, web_attack 0.6648 | 996,077 | 0.0205 | 0.0089 | 0.0135 |
| 16-02-2018 | dos 0.9987, brute_force 1.0000, botnet 0.5000, web_attack 0.5703 | 446,772 | 0.0042 | 0.0020 | 0.0000 |
| 20-02-2018 | dos 0.9997, brute_force 1.0000, botnet 0.5000, web_attack 0.5000 | 7,372,557 | 0.0110 | 0.0040 | 0.0104 |
| 21-02-2018 | dos 0.9976, brute_force 1.0000, botnet 0.5000, web_attack 0.5000 | 360,833 | 0.1041 | 0.1038 | 0.0008 |
| 22-02-2018 | dos 0.9991, brute_force 1.0000, botnet 0.5000, web_attack 0.6816 | 1,048,213 | 0.0136 | 0.0068 | 0.0111 |
| 23-02-2018 | dos 0.9980, brute_force 1.0000, botnet 0.5000, web_attack 0.5000 | 1,048,009 | 0.0133 | 0.0069 | 0.0110 |

The same six tests for `xgb-2026.11.6b`, the configuration without setting e. The last two columns
repeat the figures of `xgb-2026.11.6` from the table above.

| Day left out | Dataset label | Rows | Alerted at 0.5 (any class) | Right class at 0.5 | Alerted at the thresholds (any class) | Right class at the thresholds | Benign alert rate of the day at the thresholds | `xgb-2026.11.6`: alerted at the thresholds | right class |
|---|---|---|---|---|---|---|---|---|---|
| 15-02-2018 | DoS attacks-GoldenEye | 41,508 | 0.4637 | 0.3333 | 0.4518 | 0.3213 | 0.0073 | 0.0891 | 0.0881 |
| 15-02-2018 | DoS attacks-Slowloris | 10,990 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | 0.0073 | 0.0000 | 0.0000 |
| 16-02-2018 | DoS attacks-Hulk | 461,912 | 0.7853 | 0.7219 | 0.4656 | 0.4108 | 0.0028 | 0.4498 | 0.3981 |
| 20-02-2018 | DDoS attacks-LOIC-HTTP | 576,191 | 0.9422 | 0.9422 | 0.8769 | 0.8769 | 0.0057 | 0.0023 | 0.0023 |
| 21-02-2018 | DDOS attack-HOIC | 686,012 | 0.9996 | 0.9703 | 0.5654 | 0.5402 | 0.0001 | 0.6277 | 0.6277 |
| 21-02-2018 | DDOS attack-LOIC-UDP | 1,730 | 1.0000 | 1.0000 | 0.9925 | 0.9925 | 0.0001 | 0.9757 | 0.9757 |
| 22-02-2018 | Brute Force -Web | 249 | 0.6787 | 0.5502 | 0.5863 | 0.5502 | 0.0052 | 0.6225 | 0.5382 |
| 22-02-2018 | Brute Force -XSS | 79 | 0.7468 | 0.6962 | 0.7215 | 0.6962 | 0.0052 | 0.6709 | 0.6456 |
| 22-02-2018 | SQL Injection | 34 | 0.6176 | 0.6176 | 0.6176 | 0.6176 | 0.0052 | 0.5882 | 0.5882 |
| 23-02-2018 | Brute Force -Web | 362 | 0.3812 | 0.3398 | 0.3536 | 0.3370 | 0.0046 | 0.3674 | 0.3398 |
| 23-02-2018 | Brute Force -XSS | 151 | 0.8212 | 0.6623 | 0.7417 | 0.6490 | 0.0046 | 0.6887 | 0.6225 |
| 23-02-2018 | SQL Injection | 53 | 0.5660 | 0.4528 | 0.4717 | 0.4528 | 0.0046 | 0.5283 | 0.4717 |

Without setting e the results are more even. At the thresholds 0.8769 of the LOIC-HTTP rows of the
unseen day are alerted (against 0.0023), 0.4518 of the GoldenEye rows (against 0.0891), 0.4656 of
the Hulk rows and 0.5654 of the HOIC rows. The benign rows of the day that was left out alert at
between 0.0001 and 0.0073; for 21-02 it is 0.0001, against 0.1038 with setting e.

### Benign alerts per capture day

`xgb-2026.11.6` and `iso-2026.11.6` on every benign row of every file. The Isolation Forest is
reported separately: its alerts are capped at a confidence of 0.69 and are `ALERT_ONLY`.

| Capture day | Benign rows | Classifier at 0.5 | Classifier at the thresholds | Isolation Forest | Classifier (thresholds) or Isolation Forest | `xgb-2026.11.5` at its thresholds |
|---|---|---|---|---|---|---|
| 14-02-2018 | 667,626 | 0.0128 | 0.0079 | 0.0107 | 0.0187 | 0.0019 |
| 15-02-2018 | 996,077 | 0.0201 | 0.0096 | 0.0128 | 0.0223 | 0.0045 |
| 16-02-2018 | 446,772 | 0.0039 | 0.0030 | 0.0001 | 0.0031 | 0.0003 |
| 20-02-2018 | 7,372,557 | 0.0133 | 0.0054 | 0.0102 | 0.0156 | 0.0040 |
| 21-02-2018 | 360,833 | 0.0002 | 0.0000 | 0.0008 | 0.0008 | 0.0006 |
| 22-02-2018 | 1,048,213 | 0.0131 | 0.0081 | 0.0111 | 0.0187 | 0.0025 |
| 23-02-2018 | 1,048,009 | 0.0128 | 0.0079 | 0.0116 | 0.0189 | 0.0024 |
| 28-02-2018 | 544,200 | 0.0612 | 0.0068 | 0.0136 | 0.0198 | 0.0443 |
| 01-03-2018 | 238,037 | 0.0619 | 0.0033 | 0.0161 | 0.0194 | 0.0530 |
| 02-03-2018 | 762,384 | 0.0115 | 0.0065 | 0.0103 | 0.0168 | 0.0015 |

* At the thresholds the classifier alerts on between 0.0000 and 0.0096 of the benign rows of a day;
  it is below 1% on all ten of the ten days. In the ten-day run the two infiltration days stood out
  with 0.0443 and 0.0530; they are now at 0.0068 and 0.0033.
* At 0.5 it is between 0.0002 and 0.0619.
* The Isolation Forest flags between 0.0001 and 0.0161 of the benign rows of a day; it is trained
  on benign rows only and flags about 1% of them by construction.
* For `xgb-2026.11.6b` the classifier alerts at its thresholds on between 0.0001 and 0.0113 of the
  benign rows of a day (14-02 0.0047, 15-02 0.0059, 16-02 0.0028, 20-02 0.0048, 21-02 0.0001, 22-02
  0.0053, 23-02 0.0051, 28-02 0.0113, 01-03 0.0094 and 02-03 0.0038).

Every attack row of every file, with the day in training:

| Capture day | Dataset label | Rows | Alerted at 0.5 | Alerted at the thresholds | Right class at the thresholds | Isolation Forest | `xgb-2026.11.5` alerted at its thresholds |  |
|---|---|---|---|---|---|---|---|---|
| 14-02-2018 | FTP-BruteForce | 193,360 | 1.0000 | 0.0000 | 0.0000 | 0.0000 | 0.9167 |  |
| 14-02-2018 | SSH-Bruteforce | 187,589 | 0.9628 | 0.0000 | 0.0000 | 0.0000 | 0.9790 |  |
| 15-02-2018 | DoS attacks-GoldenEye | 41,508 | 0.9995 | 0.9008 | 0.9008 | 0.0028 | 0.7017 |  |
| 15-02-2018 | DoS attacks-Slowloris | 10,990 | 0.9866 | 0.7420 | 0.7420 | 0.6405 | 0.9836 |  |
| 16-02-2018 | DoS attacks-Hulk | 461,912 | 0.9776 | 0.7361 | 0.7361 | 0.0000 | 0.3364 |  |
| 16-02-2018 | DoS attacks-SlowHTTPTest | 139,890 | 1.0000 | 0.0000 | - | 0.0000 | 0.5344 | left out of training |
| 20-02-2018 | DDoS attacks-LOIC-HTTP | 576,191 | 0.9928 | 0.8727 | 0.8727 | 0.0000 | 0.8974 |  |
| 21-02-2018 | DDOS attack-HOIC | 686,012 | 0.9996 | 0.9171 | 0.9170 | 0.0000 | 0.2612 |  |
| 21-02-2018 | DDOS attack-LOIC-UDP | 1,730 | 1.0000 | 0.9936 | 0.9936 | 0.0000 | 0.9931 |  |
| 22-02-2018 | Brute Force -Web | 249 | 0.6827 | 0.6466 | 0.5663 | 0.2008 | 0.5863 |  |
| 22-02-2018 | Brute Force -XSS | 79 | 0.8481 | 0.7848 | 0.7848 | 0.4684 | 0.8101 |  |
| 22-02-2018 | SQL Injection | 34 | 0.6471 | 0.6471 | 0.6471 | 0.0000 | 0.6765 |  |
| 23-02-2018 | Brute Force -Web | 362 | 0.7293 | 0.6188 | 0.5967 | 0.5028 | 0.6492 |  |
| 23-02-2018 | Brute Force -XSS | 151 | 0.8675 | 0.7417 | 0.6821 | 0.5033 | 0.7748 |  |
| 23-02-2018 | SQL Injection | 53 | 0.7170 | 0.6981 | 0.6604 | 0.0000 | 0.5660 |  |
| 28-02-2018 | Infilteration | 68,871 | 0.0933 | 0.0079 | - | 0.0101 | 0.0741 | left out of training |
| 01-03-2018 | Infilteration | 93,063 | 0.0895 | 0.0052 | - | 0.0093 | 0.0733 | left out of training |
| 02-03-2018 | Bot | 286,191 | 1.0000 | 0.5026 | 0.5006 | 0.0000 | 0.9484 |  |

### Isolation Forest

`iso-2026.11.6`: 160,000 benign training rows, the same number from every day, threshold 0.6339
(the score that 1% of the benign test rows exceed). It flags 0.0020 of the attack rows of the test
split. `iso-2026.11.6b` is trained on the same rows and is the same model.

| Dataset label | Test rows | Flagged | Share |
|---|---|---|---|
| Benign | 40,000 | 400 | 0.0100 |
| Bot | 40,000 | 0 | 0.0000 |
| Brute Force -Web | 122 | 44 | 0.3607 |
| Brute Force -XSS | 46 | 24 | 0.5217 |
| DDOS attack-HOIC | 15,444 | 0 | 0.0000 |
| DDOS attack-LOIC-UDP | 37 | 0 | 0.0000 |
| DDoS attacks-LOIC-HTTP | 12,920 | 0 | 0.0000 |
| DoS attacks-GoldenEye | 938 | 2 | 0.0021 |
| DoS attacks-Hulk | 10,413 | 0 | 0.0000 |
| DoS attacks-Slowloris | 249 | 166 | 0.6667 |
| FTP-BruteForce | 20,268 | 0 | 0.0000 |
| SQL Injection | 17 | 0 | 0.0000 |
| SSH-Bruteforce | 19,732 | 0 | 0.0000 |

### Acceptance check

500 `Benign` and 500 attack rows from each of 16-02, 20-02 and 02-03, drawn with
`scripts/replay_pcap.py --label-filter <label> --sample 500 --seed 42`. The attack label of 16-02
is `DoS attacks-Hulk`, because `DoS attacks-SlowHTTPTest` is left out. The rows were first scored
in-process with the decision code of the agent (`Detector.score`). Pass: the classifier alerts on
at most 1% of the benign flows and on at least 85% of the attack flows. The table counts the flows
with an alert of the classifier and, separately, of the Isolation Forest.

| Rows (seed 42) | Flows | 11.6: classifier | 11.6: Isolation Forest | 11.6b: classifier | 11.6b: Isolation Forest | 11.5: classifier | 11.5: Isolation Forest | 11.4: classifier | 11.4: Isolation Forest |
|---|---|---|---|---|---|---|---|---|---|
| 16-02 Benign | 500 | 3 | 0 | 3 | 0 | 0 | 0 | 3 | 0 |
| 16-02 DoS attacks-Hulk | 500 | 370 | 0 | 340 | 0 | 166 | 0 | 388 | 0 |
| 20-02 Benign | 500 | 3 | 4 | 2 | 4 | 2 | 4 | 8 | 8 |
| 20-02 DDoS attacks-LOIC-HTTP | 500 | 430 | 0 | 465 | 0 | 445 | 0 | 232 | 0 |
| 02-03 Benign | 500 | 2 | 8 | 2 | 8 | 2 | 8 | 10 | 8 |
| 02-03 Bot | 500 | 236 | 0 | 494 | 0 | 479 | 0 | 500 | 0 |
| all benign flows | 1,500 | 8 | 12 | 7 | 12 | 4 | 12 | 21 | 16 |
| all attack flows | 1,500 | 1,036 | 0 | 1,299 | 0 | 1,090 | 0 | 1,120 | 0 |

* `xgb-2026.11.6`: 0.53% of the benign flows and 69.1% of the attack flows. **Fail**, on the attack
  condition: 236 of the 500 `Bot` flows and 370 of the 500 Hulk flows are alerted.
* `xgb-2026.11.6b`: 0.47% and 86.6%. **Pass**. 494 of the `Bot` flows, 465 of the LOIC-HTTP flows
  and 340 of the Hulk flows are alerted.
* `xgb-2026.11.5`: 0.27% and 72.7%. `xgb-2026.11.4`: 1.40% and 74.7%; the attack rows of 16-02 and
  20-02 are of days it was not trained on. Neither meets both conditions.
* The Isolation Forest flags between 0.80% and 1.07% of the benign flows and none of the attack
  flows, with every pair of models.

**Activation.** `xgb-2026.11.6` failed the check, so `xgb-2026.11.4` and `iso-2026.11.4` were
registered and activated with `SENTINEL_DRY_RUN` still true, and the detection agent was restarted.
It logs the two versions and that there is no `thresholds.json`: `xgb-2026.11.4` alerts at 0.5. The
1,000 rows of 16-02 were then replayed through the running agent. It raised 3 alerts for the 500
benign flows and 388 for the 500 Hulk flows (357 as `ddos`, 30 as `botnet`, 1 as `dos`), the same
alerts as the in-process scoring of these rows. The replay of the other two days was not repeated
live.

`xgb-2026.11.4` was activated because the rule of this run said so, not because it does well on the
check: it meets neither condition. `xgb-2026.11.6b` meets both.

**Final activation.** After the results were reviewed, `xgb-2026.11.6b` and `iso-2026.11.6b` were
registered and activated, with `SENTINEL_DRY_RUN` still true, and the detection agent was
restarted. It logs the two versions and the thresholds of the classifier (dos 0.9877, brute_force
0.9821, botnet 0.8388, web_attack 0.5352). The 3,000 rows of the acceptance check were then
replayed through the running agent, 500 flows per file and label with
`scripts/replay_pcap.py --sample 500 --seed 42`. The table counts the flows for which the agent
stored an alert, next to the in-process scoring of the same rows.

| Rows (seed 42) | Flows | Running agent: classifier | Running agent: Isolation Forest | In-process: classifier | In-process: Isolation Forest |
|---|---|---|---|---|---|
| 16-02 Benign | 500 | 3 | 0 | 3 | 0 |
| 16-02 DoS attacks-Hulk | 500 | 340 | 0 | 340 | 0 |
| 20-02 Benign | 500 | 2 | 4 | 2 | 4 |
| 20-02 DDoS attacks-LOIC-HTTP | 500 | 465 | 0 | 465 | 0 |
| 02-03 Benign | 500 | 2 | 8 | 2 | 8 |
| 02-03 Bot | 500 | 494 | 0 | 494 | 0 |
| all benign flows | 1,500 | 7 | 12 | 7 | 12 |
| all attack flows | 1,500 | 1,299 | 0 | 1,299 | 0 |

The running agent raised the same alerts as the in-process scoring, class by class, for all six
parts. The classifier alerted on 7 of the 1,500 benign flows (0.47%, limit 1%) and on 1,299 of the
1,500 attack flows (86.6%, at least 85%). The Isolation Forest flagged 12 benign flows (0.80%) and
0 attack flows; its alerts are `ALERT_ONLY`. The flows of the 20-02 file carry the addresses of
their CSV rows, the others the lab addresses.

Setting e is off by default since this result: `python ml/prepare_dataset.py` now prepares the
split of `xgb-2026.11.6b`, and `--drop-conflicts` gives the split of `xgb-2026.11.6`.

### What remains weak

* **`brute_force` at the thresholds.** A flow of one packet in each direction without payload is an
  `FTP-BruteForce` row in one file and a benign row in another. In `xgb-2026.11.6b` the threshold
  of `brute_force` is 0.9821 and 0.3858 of the `FTP-BruteForce` test rows raise an alert (0.9605 of
  the `SSH-Bruteforce` rows). In `xgb-2026.11.6` the class is switched off.
* **`dos` at the thresholds.** 0.6845 of the Hulk test rows and 0.7537 of the HOIC test rows raise
  an alert in `xgb-2026.11.6b`, against 0.9774 and 0.9995 at 0.5.
* **`web_attack`.** 928 rows in ten days. About six in ten are alerted on the same days, and
  between 0.3398 and 0.6456 of the rows of a label on an unseen day.
* **A day the model has not seen.** For the dos family the share of rows alerted at the thresholds
  is between 0.0000 and 0.8769 per label in `xgb-2026.11.6b`, and in `xgb-2026.11.6` between 0.0000
  and 0.6277 per label.
* **Benign traffic of a day the model has not seen.** At the thresholds the classifier alerts on
  0.1038 of the benign rows of 21-02 when that day is left out (0.0000 with the day in training).
  The benign traffic of that day is unlike the other days (`docs/datasets.md`). On the other five
  days that were left out it is between 0.0020 and 0.0089. This is `xgb-2026.11.6`; with
  `xgb-2026.11.6b` it is at most 0.0073 on the six days.
* **Infiltration is not detected**, and `DoS attacks-SlowHTTPTest` is reported as `brute_force`
  when it is reported.
* **An attack class that was not in training is mostly missed.** This was measured in the five-day
  run and not repeated.
* **`brute_force` and `botnet` occur on one day each.** Their recall on another day cannot be
  measured with this dataset.
* **Distinguishing dos from ddos** is left to the correlation agent, which does not exist yet.
* **Nothing was measured on the lab testbed.**

### How to reproduce

The active models, `xgb-2026.11.6b` and `iso-2026.11.6b` (settings a to d; the default):

```
python ml/prepare_dataset.py
python ml/train_xgboost.py --version xgb-2026.11.6b
python ml/train_isoforest.py --version iso-2026.11.6b
python ml/evaluate.py --model ml/models/xgb-2026.11.6b
python ml/evaluate.py --model ml/models/iso-2026.11.6b
```

`xgb-2026.11.6` and `iso-2026.11.6`, with setting e as well:

```
python ml/prepare_dataset.py --drop-conflicts
python ml/train_xgboost.py --version xgb-2026.11.6
python ml/train_isoforest.py --version iso-2026.11.6
python ml/evaluate.py --model ml/models/xgb-2026.11.6
python ml/evaluate.py --model ml/models/iso-2026.11.6
```

A day left out, for example 16-02-2018, and every row of a file with the active models. Add
`--drop-conflicts` to the first command for the tests of `xgb-2026.11.6`.

```
python ml/prepare_dataset.py --exclude-files "Friday-16-02*"
python ml/train_xgboost.py --version xgb-lodo-16-02
python ml/train_isoforest.py --version iso-lodo-16-02
python ml/evaluate.py --model ml/models/xgb-lodo-16-02 --csv ml/data/cse-cic-ids2018/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv --anomaly-model ml/models/iso-lodo-16-02
python ml/evaluate.py --model ml/models/xgb-2026.11.6b --csv ml/data/cse-cic-ids2018/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv --anomaly-model ml/models/iso-2026.11.6b
```

The rows of the acceptance check, for each of the three days and its two labels:

```
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv --label-filter Benign --sample 500 --seed 42
python scripts/replay_pcap.py --csv ml/data/cse-cic-ids2018/Friday-16-02-2018_TrafficForML_CICFlowMeter.csv --label-filter "DoS attacks-Hulk" --sample 500 --seed 42
```

The earlier models are reproduced with `--as-dataset`, which turns the five settings off. The
commands of the earlier sections carry it. With it and the five files of that time the preparation
gives exactly the split `xgb-2026.11.4` was trained on. To keep the processed split of one model
while another is prepared, set `SENTINELAI_PROCESSED_DIR` to another folder.

## Dataset problems found

Errors in CIC-IDS2017 and CSE-CIC-IDS2018 have been reported before: L. Liu, G. Engelen, T. Lynar,
D. Essam, W. Joosen, "Error Prevalence in NIDS Datasets: A Case Study on CIC-IDS-2017 and
CSE-CIC-IDS-2018", IEEE CNS 2022. The three problems below were measured on the files used in this
project.

The counts are those of `docs/datasets.md` ("What is odd in these files") and of "Ten capture
days"; the count of problem 3 on the files was added with the final run. A feature vector is the 72
features the model is trained on. The consequences are for `xgb-2026.11.5` on its test split, at
0.5 and at the chosen thresholds. Where a line names a model trained without a day, that model is
trained on the other nine days and scores every row of the day left out.

1. **`DoS attacks-SlowHTTPTest` (16-02-2018) is the same traffic as `FTP-BruteForce`
   (14-02-2018).** The mapping follows the dataset: the first is `dos`, the second `brute_force`.
   * Measured: 139,884 of the 139,890 `DoS attacks-SlowHTTPTest` rows (99.9957%) have a feature
     vector that also occurs as `FTP-BruteForce`, and 193,353 of the 193,360 `FTP-BruteForce` rows
     (99.9964%) have one that also occurs as `DoS attacks-SlowHTTPTest`. The first label holds 55
     distinct vectors and the second 54; 52 occur under both. Every row of both labels goes to port
     21 and is one packet in each direction without payload. The counts are the same with all 78
     features.
   * Consequence: 4,594 of the 8,515 `DoS attacks-SlowHTTPTest` test rows are taken for
     `brute_force`, and 1,698 of the 20,309 `FTP-BruteForce` test rows for `dos`. 0.9964 of the
     `DoS attacks-SlowHTTPTest` test rows raise an alert at 0.5. At the chosen thresholds 0.5393
     raise an alert and 0.0000 raise one for `dos`.
   * A model trained without 16-02-2018 takes 139,569 of the 139,890 `DoS attacks-SlowHTTPTest`
     rows for `brute_force`.

2. **`Infilteration` rows (28-02-2018 and 01-03-2018) share their feature vectors with `Benign`
   rows of the same file.**

   | File | `Infilteration` rows | Vector also occurs as `Benign` | Share | `Benign` rows | Vector also occurs as `Infilteration` | Share |
   |---|---|---|---|---|---|---|
   | 28-02-2018 | 68,871 | 58,284 | 0.8463 | 544,200 | 172,756 | 0.3174 |
   | 01-03-2018 | 93,063 | 41,083 | 0.4415 | 238,037 | 58,211 | 0.2445 |

   * The three most common ports are 53, 443 and 3389 on both days, for both labels.
   * Consequence: in the test split 6,322 of the 40,000 benign rows are taken for `infiltration`,
     and 11,348 of the 32,387 `Infilteration` rows for benign. At 0.5 this class causes 5,922 of
     the 6,605 benign alerts.
   * The threshold chosen for `infiltration` is 0.9937. With it 1 benign test row alerts as
     `infiltration`, and the recall of the class is 0.0016, against 0.5374 at 0.5. 0.0742 of the
     `Infilteration` test rows raise an alert for any attack class.

3. **`DoS attacks-Hulk` (16-02-2018, class `dos`) and `DDOS attack-HOIC` (21-02-2018, class `ddos`)
   overlap: the same feature vectors occur under both classes.**
   * Measured on the files: 313,964 of the 461,912 `DoS attacks-Hulk` rows (0.6797) have a feature
     vector that also occurs as `DDOS attack-HOIC`, and 519,979 of the 686,012 `DDOS attack-HOIC`
     rows (0.7580) have one that also occurs as `DoS attacks-Hulk`. The two labels share 34,240
     distinct vectors. Every row of both labels has `Dst Port` 80. With all 78 features the two
     labels share 0 vectors: the two days differ in the shortcut features, the ones that describe
     the capture and not the flow.
   * In the splits of `xgb-2026.11.5`: 0.6566 of the 21,663 `DDOS attack-HOIC` test rows have a
     feature vector that also occurs in a `dos` row of the training split, and 0.5276 of the 28,240
     `DoS attacks-Hulk` test rows have one that also occurs in a `ddos` row.
   * Consequence: 6,405 of the 28,240 `DoS attacks-Hulk` test rows are taken for `ddos`, and 6,359
     of the 21,663 `DDOS attack-HOIC` test rows for `dos`. The probability is split between the two
     classes: the median probability of the most likely class is 0.653 for `DoS attacks-Hulk` and
     0.614 for `DDOS attack-HOIC`. The thresholds are 0.9184 for `dos` and 0.9455 for `ddos`. At
     0.5 0.9622 of the `DoS attacks-Hulk` rows and 0.9833 of the `DDOS attack-HOIC` rows raise an
     alert; at the chosen thresholds 0.3363 and 0.2576.
   * A model trained without 16-02-2018 takes 333,149 of the 461,912 `DoS attacks-Hulk` rows for
     `ddos`. A model trained without 21-02-2018 takes 667,596 of the 686,012 `DDOS attack-HOIC`
     rows for `dos`.

### What was done about them

| Problem | Setting of the class configuration | Measured effect |
|---|---|---|
| 1. `DoS attacks-SlowHTTPTest` = `FTP-BruteForce` | b: the label is left out of training and of the recall tables | The model takes 139,889 of the 139,890 rows for `brute_force`. No dos row is taken for `brute_force` any more (0 in the test split of `xgb-2026.11.6`, 4,594 in `xgb-2026.11.5`). |
| 2. `Infilteration` = benign | c: the class is left out of the classifier | At 0.5 0.0214 of the benign test rows raise an alert, against 0.1651 with the class. The infiltration rows are not detected: the classifier and the Isolation Forest together report 0.0180 and 0.0145 of them. |
| 3. Hulk / HOIC overlap | a: `ddos` is merged into `dos` | 39,658 of the 40,001 dos test rows are given their class (0.9914); with two classes it was 0.6705 for `dos` and 0.8183 for `ddos`. |

Two more settings do not answer one of the three problems directly. Setting d takes the same number
of benign rows from every day. Setting e leaves training rows with conflicting labels out of the
fitting; it was measured to do harm, is the reason `xgb-2026.11.6` fails its acceptance check
("Final 7th-semester model (cleaned classes)"), and is off by default.

The problems are not solved by these settings, only kept out of the classifier. A flow of one
packet in each direction without payload is still benign in one file and a brute-force attempt in
another, and an infiltration flow still looks like a benign flow.
