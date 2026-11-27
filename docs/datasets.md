# Datasets

| Dataset | Use | Source |
|---|---|---|
| CSE-CIC-IDS2018 | main training / benchmark (CICFlowMeter features, labelled) | Canadian Institute for Cybersecurity (AWS open data) |
| CIC-IDS2017 | cross-dataset validation | Canadian Institute for Cybersecurity |
| UNSW-NB15 | cross-dataset validation (different feature set, mapped subset) | UNSW Canberra |
| Lab captures | demo and end-to-end tests | this project's testbed |

Place downloaded CSV files under `ml/data/<dataset>/` (git-ignored). `ml/prepare_dataset.py`
cleans the files, drops leakage columns (timestamps, ids), maps dataset labels to the
`attack_type` enum (`benign, dos, ddos, brute_force, botnet, port_scan, web_attack, infiltration`)
and writes `ml/data/processed/{train,test}.parquet`.

## CSE-CIC-IDS2018: files used

The ten CSV files of the folder `Processed Traffic Data for ML Algorithms` in the public bucket
`s3://cse-cic-ids2018` (region `ca-central-1`), one per capture day, 6.9 GB in total. They go in
`ml/data/cse-cic-ids2018/`:

```
aws s3 sync --no-sign-request --region ca-central-1 "s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/" ml/data/cse-cic-ids2018/
```

| File | Size | Attack labels in the file | attack_type |
|---|---|---|---|
| Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv | 358 MB | FTP-BruteForce, SSH-Bruteforce | brute_force |
| Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv | 376 MB | DoS attacks-GoldenEye, DoS attacks-Slowloris | dos |
| Friday-16-02-2018_TrafficForML_CICFlowMeter.csv | 334 MB | DoS attacks-SlowHTTPTest, DoS attacks-Hulk | dos |
| Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv | 4055 MB | DDoS attacks-LOIC-HTTP | ddos |
| Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv | 329 MB | DDOS attack-HOIC, DDOS attack-LOIC-UDP | ddos |
| Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv | 383 MB | Brute Force -Web, Brute Force -XSS, SQL Injection | web_attack |
| Friday-23-02-2018_TrafficForML_CICFlowMeter.csv | 383 MB | Brute Force -Web, Brute Force -XSS, SQL Injection | web_attack |
| Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv | 209 MB | Infilteration | infiltration |
| Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv | 108 MB | Infilteration | infiltration |
| Friday-02-03-2018_TrafficForML_CICFlowMeter.csv | 352 MB | Bot | botnet |

Every file also holds `Benign` rows. Sizes are those reported by the bucket; the attack labels are
those of the dataset description. `ml/prepare_dataset.py` prints the labels and row counts it
actually finds, and logs and drops any label that is not in its mapping.

Notes on the format:

* Each file has the 80 CICFlowMeter columns (`Dst Port`, `Protocol`, `Timestamp`, 76 flow
  statistics, `Label`). The 20-02-2018 file has four more: `Flow ID`, `Src IP`, `Src Port`, `Dst IP`.
* Some files repeat the header row inside the data, and `Flow Byts/s` / `Flow Pkts/s` contain
  `Infinity` and `NaN` for flows with zero duration. `prepare_dataset.py` handles both.
* The 20-02-2018 file is 4 GB. `prepare_dataset.py`, `evaluate.py --csv` and `replay_pcap.py` read
  every file in chunks and never load one whole.
* The dataset has no port-scan traffic, so a model trained on it alone has no `port_scan` class.
* `prepare_dataset.py` reads whatever CSV files are in the folder, so a subset of the days also
  works; the classes of the missing days are then absent from the model. A classifier raises no
  alert for a class it was not trained on (`docs/evaluation.md`, "Cross-day tests").

The 80 columns without `Timestamp` and `Label` give 78 features. `prepare_dataset.py` leaves six
of them out by default (`Dst Port`, `Fwd Seg Size Min`, `Init Fwd Win Byts`, `Init Bwd Win Byts`,
`Fwd Header Len`, `Bwd Header Len`), so a model is trained on 72; the reason is in
`docs/evaluation.md`, "Known limitation: shortcut features". The list used by a trained model is
saved as `features.json` next to it (see also `ml/features/cicflowmeter_features.md`).

## CSE-CIC-IDS2018: the ten files as measured

All ten files are on disk and are used for training and evaluation. The figures are measured on the
files themselves; every file is read in chunks, none is loaded whole.

| File | Size (bytes) | Columns | Rows | Labels and rows | Repeated header rows |
|---|---|---|---|---|---|
| Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv | 358,223,333 | 80 | 1,048,575 | Benign 667,626; FTP-BruteForce 193,360; SSH-Bruteforce 187,589 | 0 |
| Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv | 375,945,899 | 80 | 1,048,575 | Benign 996,077; DoS attacks-GoldenEye 41,508; DoS attacks-Slowloris 10,990 | 0 |
| Friday-16-02-2018_TrafficForML_CICFlowMeter.csv | 333,723,605 | 80 | 1,048,574 | Benign 446,772; DoS attacks-Hulk 461,912; DoS attacks-SlowHTTPTest 139,890 | 1 |
| Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv | 4,054,925,350 | 84 | 7,948,748 | Benign 7,372,557; DDoS attacks-LOIC-HTTP 576,191 | 0 |
| Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv | 328,893,673 | 80 | 1,048,575 | Benign 360,833; DDOS attack-HOIC 686,012; DDOS attack-LOIC-UDP 1,730 | 0 |
| Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv | 382,636,202 | 80 | 1,048,575 | Benign 1,048,213; Brute Force -Web 249; Brute Force -XSS 79; SQL Injection 34 | 0 |
| Friday-23-02-2018_TrafficForML_CICFlowMeter.csv | 382,840,456 | 80 | 1,048,575 | Benign 1,048,009; Brute Force -Web 362; Brute Force -XSS 151; SQL Injection 53 | 0 |
| Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv | 209,249,758 | 80 | 613,071 | Benign 544,200; Infilteration 68,871 | 33 |
| Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv | 107,842,858 | 80 | 331,100 | Benign 238,037; Infilteration 93,063 | 25 |
| Friday-02-03-2018_TrafficForML_CICFlowMeter.csv | 352,368,373 | 80 | 1,048,575 | Benign 762,384; Bot 286,191 | 0 |

Nine files have the same 80 columns in the same order. The 20-02-2018 file has 84: `Flow ID`,
`Src IP`, `Src Port` and `Dst IP` come first, then the same 80 columns in the same order. Three
files repeat the header row inside the data (16-02 once, 28-02 33 times, 01-03 25 times). Together
the files hold 16,232,943 labelled rows. With the default cap of 200,000 rows per class
`prepare_dataset.py` keeps 1,162,862 of them.

| attack_type | Rows in the ten files | Rows kept |
|---|---|---|
| benign | 13,484,708 | 200,000 |
| dos | 654,300 | 200,000 |
| ddos | 1,263,933 | 200,000 |
| brute_force | 380,949 | 200,000 |
| botnet | 286,191 | 200,000 |
| web_attack | 928 | 928 |
| infiltration | 161,934 | 161,934 |

The cap is per class. A class that occurs on two days shares one cap between them, and a small
label inside a large class is sampled with its class. A class with fewer than 5,000 rows is always
kept whole. Per dataset label:

| Dataset label | Day | attack_type | Rows | Rows kept |
|---|---|---|---|---|
| Benign | all ten | benign | 13,484,708 | 200,000 |
| Bot | 02-03 | botnet | 286,191 | 200,000 |
| FTP-BruteForce | 14-02 | brute_force | 193,360 | 101,545 |
| SSH-Bruteforce | 14-02 | brute_force | 187,589 | 98,455 |
| DDOS attack-HOIC | 21-02 | ddos | 686,012 | 108,313 |
| DDOS attack-LOIC-UDP | 21-02 | ddos | 1,730 | 292 |
| DDoS attacks-LOIC-HTTP | 20-02 | ddos | 576,191 | 91,395 |
| DoS attacks-GoldenEye | 15-02 | dos | 41,508 | 12,814 |
| DoS attacks-Hulk | 16-02 | dos | 461,912 | 141,201 |
| DoS attacks-SlowHTTPTest | 16-02 | dos | 139,890 | 42,576 |
| DoS attacks-Slowloris | 15-02 | dos | 10,990 | 3,409 |
| Infilteration | 28-02, 01-03 | infiltration | 161,934 | 161,934 |
| Brute Force -Web | 22-02, 23-02 | web_attack | 611 | 611 |
| Brute Force -XSS | 22-02, 23-02 | web_attack | 230 | 230 |
| SQL Injection | 22-02, 23-02 | web_attack | 87 | 87 |

`Benign` is one label over ten days: of the 13,484,708 benign rows 200,000 are kept, about one in
67.

| Model | Files it was trained on |
|---|---|
| `xgb-2026.11.1`, `iso-2026.11.1`, `xgb-2026.11.2`, `iso-2026.11.2` | 14-02-2018 |
| `xgb-2026.11.3`, `iso-2026.11.3` | 14-02-2018 and 15-02-2018 |
| `xgb-2026.11.4`, `iso-2026.11.4` | 14-02, 15-02, 21-02, 22-02 and 02-03-2018 |
| `xgb-2026.11.5`, `iso-2026.11.5` | all ten |
| `xgb-2026.11.6b`, `iso-2026.11.6b` (the active models) | all ten, with the class configuration (below) |
| `xgb-2026.11.6`, `iso-2026.11.6` | all ten, with the class configuration and `--drop-conflicts` |

`prepare_dataset.py --files "<pattern>" ...` selects the files to read and
`--exclude-files "<pattern>" ...` leaves files out; both take one or more patterns. Without them
every CSV in the folder is used. The five files of `xgb-2026.11.4` are selected with
`--files "Wednesday-14-02*" "Thursday-15-02*" "Wednesday-21-02*" "Thursday-22-02*" "Friday-02-03*"`,
which gives exactly the split that model was trained on.

The counts of rows kept above are those of the preparation up to `xgb-2026.11.5`
(`--as-dataset`). Since the final model `prepare_dataset.py` applies a class configuration by
default (`ml/README.md`): `ddos` is merged into `dos`, the label `DoS attacks-SlowHTTPTest` and
the class `infiltration` are left out, and the benign rows are sampled per file, the same number
from every day. The rows kept with it are in `docs/evaluation.md`, "Final 7th-semester model
(cleaned classes)".

### What is odd in these files

* **`DoS attacks-SlowHTTPTest` of 16-02-2018 is the same traffic as `FTP-BruteForce` of
  14-02-2018.** All 139,890 rows go to port 21, as all 193,360 `FTP-BruteForce` rows do; every row
  of both labels is one packet in each direction without payload. The SlowHTTPTest rows hold 55
  distinct feature vectors and the FTP rows 54; 52 vectors occur under both labels. 139,884 of the
  139,890 SlowHTTPTest rows (99.9957%) have a vector that also occurs as `FTP-BruteForce`, and
  193,353 of the 193,360 FTP rows (99.9964%) have one that also occurs as SlowHTTPTest. The most
  common vector is the same: 87,297 FTP rows and 62,024 SlowHTTPTest rows. The counts are the same
  with all 78 features, `Dst Port` included. The mapping follows the dataset: SlowHTTPTest is `dos`
  and FTP-BruteForce is `brute_force`. No model can tell the two apart, so one of the two classes
  is always wrong on these rows (`docs/evaluation.md`, "Ten capture days").
* **`Infilteration` rows share their feature vectors with `Benign` rows of the same file.** On
  28-02-2018 58,284 of the 68,871 `Infilteration` rows (0.8463) have a feature vector (72 features)
  that also occurs in a `Benign` row of that file, and 172,756 of the 544,200 `Benign` rows
  (0.3174) have one that also occurs as `Infilteration`. On 01-03-2018 it is 41,083 of 93,063
  (0.4415) and 58,211 of 238,037 (0.2445). The `Infilteration` rows also go to the same ports as
  benign traffic: the three most common are 53, 443 and 3389 on both days, for both labels. A flow
  that is identical to a benign flow cannot be detected from its features.
* **`DoS attacks-Hulk` of 16-02-2018 and `DDOS attack-HOIC` of 21-02-2018 share most of their
  feature vectors.** 313,964 of the 461,912 Hulk rows (0.6797) have a
  feature vector (72 features) that also occurs as HOIC, and 519,979 of the 686,012
  HOIC rows (0.7580) have one that also occurs as Hulk; 34,240 distinct vectors
  occur under both labels. The dataset calls one `dos` and the other `ddos`. With all 78 features
  no vector is shared (0): the two days differ only in the shortcut features.
* **Attack rows share one destination port.** Every row of `DDOS attack-HOIC`,
  `DDOS attack-LOIC-UDP`, `DDoS attacks-LOIC-HTTP`, `DoS attacks-GoldenEye`,
  `DoS attacks-Slowloris`, `DoS attacks-Hulk`, `SQL Injection` has `Dst Port` 80, and so has every
  `Brute Force -Web` and `Brute Force -XSS` row of 22-02-2018. Every `FTP-BruteForce` and every
  `DoS attacks-SlowHTTPTest` row has port 21, 187,559 of the 187,589 `SSH-Bruteforce` rows have
  port 22 (the other 30 have port 21), and 281,634 of the 286,191 `Bot` rows have port 8080.
  `Dst Port` is one of the features left out of training for this reason.
* **Some `Brute Force -Web` rows of 23-02-2018 are not web traffic.** Of its 362 rows 211 go to
  port 80, 126 to port 500 over UDP and 21 to port 0. Of the 151 `Brute Force -XSS` rows 146 go to
  port 80. On 22-02-2018 every web attack row goes to port 80.
* **`FTP-BruteForce` is a handful of flows repeated.** The 193,360 rows hold only 54 distinct
  feature vectors (72 features); the most common one covers 87,297 rows (45.15%).
  `DoS attacks-SlowHTTPTest` is the same: 55 vectors, the most common one covers 62,024 rows
  (44.34%). For `SSH-Bruteforce` the most common vector covers 41,971 of 187,589 rows (22.37%). No
  other attack label is dominated like this: the most common vector covers at most 5.7% of the rows
  of a label (`Infilteration`, 01-03-2018).
* **The benign traffic of 16-02-2018 and of 21-02-2018 is unlike the other days.**

  | File | Benign rows | To a port below 1024 | To port 53 | TCP | One packet each way | No forward packet with payload | Median duration (microseconds) |
  |---|---|---|---|---|---|---|---|
  | 14-02-2018 | 667,626 | 0.7155 | 0.2968 | 0.6716 | 0.2916 | 0.5148 | 29,410 |
  | 15-02-2018 | 996,077 | 0.7605 | 0.3344 | 0.6345 | 0.3306 | 0.5652 | 23,147 |
  | 16-02-2018 | 446,772 | 0.0007 | 0.0000 | 0.9996 | 0.0001 | 0.0099 | 4,302,298 |
  | 20-02-2018 | 7,372,557 | 0.6996 | 0.3333 | 0.6402 | 0.3221 | 0.5284 | 24,555 |
  | 21-02-2018 | 360,833 | 0.0061 | 0.0000 | 0.9945 | 0.0003 | 0.0008 | 1,465 |
  | 22-02-2018 | 1,048,213 | 0.6485 | 0.2792 | 0.6927 | 0.2655 | 0.5321 | 81,557 |
  | 23-02-2018 | 1,048,009 | 0.6416 | 0.2652 | 0.7058 | 0.2565 | 0.5331 | 94,976 |
  | 28-02-2018 | 544,200 | 0.7195 | 0.3446 | 0.6299 | 0.4143 | 0.5852 | 2,067 |
  | 01-03-2018 | 238,037 | 0.6532 | 0.3431 | 0.6196 | 0.3975 | 0.5719 | 19,653 |
  | 02-03-2018 | 762,384 | 0.5991 | 0.2530 | 0.7169 | 0.2410 | 0.4729 | 237,599 |

  On the other eight days between 25% and 35% of the benign rows are DNS (port 53); on these two
  days almost none is, and more than 99% of the benign rows are TCP. Both files are also the only
  ones without an `Infinity` or `NaN` cell; the other eight have between 4,004 and 82,139
  `Infinity` cells in `Flow Byts/s` and `Flow Pkts/s`.
* **The addresses of 20-02-2018.** The 576,191 `DDoS attacks-LOIC-HTTP` rows come from 10 source
  addresses and all go to one destination, `172.31.69.25`. The benign rows of that file have 31,281
  distinct source addresses. The addresses are not features; `scripts/replay_pcap.py` puts them in
  the replayed flows.
* **A few rows carry a timestamp of January 1970:** 4 rows of 14-02-2018 and 8 rows of 22-02-2018.
  `Timestamp` is not a feature.
* **Web attacks are very few:** 928 rows on the two days together, against tens or hundreds of
  thousands for every other attack class.

Order of the rows: only the 21-02-2018 file is close to time order. `Timestamp` is a 12-hour clock
without AM / PM, so the order of the others cannot be rebuilt. Row numbers count the data rows of a
file from 0.

| File | Consecutive rows with a non-decreasing timestamp | Where the attack rows are |
|---|---|---|
| 14-02-2018 | 72.37% | `FTP-BruteForce` in rows 94 to 383,185; `SSH-Bruteforce` in rows 179,431 to 383,186 (of 1,048,575) |
| 15-02-2018 | 63.48% | `DoS attacks-GoldenEye` in rows 44 to 54,420; `DoS attacks-Slowloris` in rows 28,626 to 54,422 (of 1,048,575) |
| 16-02-2018 | 74.35% | `DoS attacks-SlowHTTPTest` in rows 97 to 1,048,573; `DoS attacks-Hulk` in rows 91,700 to 999,997 (of 1,048,574) |
| 20-02-2018 | 62.54% | `DDoS attacks-LOIC-HTTP` in rows 63 to 577,785 (of 7,948,748) |
| 21-02-2018 | 99.61% | `DDOS attack-LOIC-UDP` in rows 277 to 3,865; `DDOS attack-HOIC` in rows 3,930 to 1,048,569 (of 1,048,575) |
| 22-02-2018 | 63.73% | `Brute Force -Web` in rows 295 to 734; `Brute Force -XSS` in rows 1,133 to 1,314; `SQL Injection` in rows 1,602 to 2,824 (of 1,048,575) |
| 23-02-2018 | 63.92% | `Brute Force -Web` in rows 339 to 700; `Brute Force -XSS` in rows 1,018 to 1,355; `SQL Injection` in rows 1,504 to 2,401 (of 1,048,575) |
| 28-02-2018 | 61.25% | `Infilteration` in rows 381,836 to 613,070 (of 613,071) |
| 01-03-2018 | 88.58% | `Infilteration` in rows 117,644 to 294,043 (of 331,100) |
| 02-03-2018 | 72.14% | `Bot` in rows 1,234 to 357,420 (of 1,048,575) |
