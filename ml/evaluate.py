"""Re-compute the metrics of a trained model on test.parquet and write evaluation.md.

usage: python ml/evaluate.py --model ml/models/xgb-2026.11.1
       python ml/evaluate.py --model ml/models/xgb-2026.11.1 --csv ml/data/<dataset>/<file>.csv
                             [--anomaly-model ml/models/iso-2026.11.1]

XGBoost: precision / recall / F1 / false-positive rate per class, the confusion matrix, the
features the trees rely on (gain, distinct split thresholds), a shuffle test of the most important
features and the detection rate per dataset label. Isolation Forest: share of each class flagged
as anomaly. Both reports end with the share of test rows that are identical to a training row.
Every number in the report is computed by this run.

A row raises an alert by the rule of the detection agent: the most likely class is an attack class
and its probability is at least the threshold of that class in thresholds.json of the model, or
0.5 for a model without that file. A model with thresholds is also reported at 0.5.

With --csv the model scores every labelled row of a raw CSV instead of test.parquet, for example
a capture day it was not trained on, and the report shows the rows alerted per dataset label.
With --anomaly-model the same rows are also scored by that Isolation Forest, which shows what the
agent does with an attack class the classifier was not trained on.
"""

import argparse
import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from mlcommon import (
    ALERT_PROBABILITY,
    BENIGN,
    CONFLICT_COLUMN,
    DATASET_LABEL_COLUMN,
    ISOLATION_FOREST,
    PROCESSED_DIR,
    RANDOM_STATE,
    XGBOOST,
    alerted_rows,
    anomaly_scores,
    isolation_forest_metrics,
    load_dataset_labels,
    load_split,
    markdown_table,
    model_type_of,
    operating_point,
    read_feature_list,
    read_json,
    read_thresholds,
    utc_now,
    xgboost_metrics,
)
from prepare_dataset import clean_chunk, label_key, map_label, model_class, read_chunks

GAIN_ROWS = 10  # features listed in the importance table
SHUFFLE_FEATURES = 5  # features with the most gain that are shuffled in turn
# A class counts as detected through a single rule when one feature carries at least this share of
# the gain of the trees of that class and is split at no more than this many distinct values.
SINGLE_RULE_GAIN = 0.5
SINGLE_RULE_THRESHOLDS = 2


def speed_section(rows: int, seconds: float) -> list[str]:
    per_second = int(rows / seconds) if seconds > 0 else 0
    return [
        "## Scoring speed",
        "",
        "Batch scoring of the test split on the machine that ran this evaluation.",
        "",
        markdown_table(["rows", "seconds", "rows per second"], [[rows, round(seconds, 3), per_second]]),
    ]


def feature_gain(booster, num_class: int = 1, class_index: int | None = None) -> list[dict]:
    """Per feature used by the trees: share of the total gain, splits and distinct thresholds.

    A feature that carries most of the gain through one or two thresholds is a single rule, which
    is how a shortcut feature of the dataset shows up (docs/evaluation.md). With `class_index`
    only the trees of that class are read: a multi-class model has one tree per class in every
    boosting round, and tree number t belongs to class t % num_class.
    """
    gain: dict[str, float] = {}
    thresholds: dict[str, set] = {}
    splits: dict[str, int] = {}

    def walk(node: dict) -> None:
        if "leaf" in node:
            return
        name = node["split"]
        gain[name] = gain.get(name, 0.0) + float(node["gain"])
        thresholds.setdefault(name, set()).add(float(node["split_condition"]))
        splits[name] = splits.get(name, 0) + 1
        for child in node["children"]:
            walk(child)

    for number, tree in enumerate(booster.get_dump(dump_format="json", with_stats=True)):
        if class_index is None or number % num_class == class_index:
            walk(json.loads(tree))
    total = sum(gain.values())
    table = [
        {
            "feature": name,
            "gain_share": value / total if total else 0.0,
            "splits": splits[name],
            "distinct_thresholds": len(thresholds[name]),
            "thresholds": sorted(thresholds[name])[:5],
        }
        for name, value in gain.items()
    ]
    return sorted(table, key=lambda row: -row["gain_share"])


def alert_rule(thresholds: dict | None) -> str:
    """The alert rule in words, for the reports."""
    if thresholds:
        return "an attack class with a probability of at least its threshold in `thresholds.json`"
    return f"an attack class with probability >= {ALERT_PROBABILITY}"


def alert_rates(proba: np.ndarray, y_true: np.ndarray, classes: list[str], thresholds=None) -> dict:
    """Accuracy and the share of attack / benign rows that raise an alert with the agent's rule."""
    predicted = proba.argmax(axis=1)
    alerted = alerted_rows(proba, classes, thresholds)
    attack = y_true != classes.index(BENIGN)
    return {
        "accuracy": float((predicted == y_true).mean()),
        "attack_alerted": float(alerted[attack].mean()) if attack.any() else None,
        "benign_alerted": float(alerted[~attack].mean()) if (~attack).any() else None,
    }


def shuffle_test(
    model, features: pd.DataFrame, y_true: np.ndarray, classes: list[str], names: list[str], thresholds=None
):
    """Score the rows with one feature shuffled between them at a time; the first row is unshuffled."""
    rng = np.random.default_rng(RANDOM_STATE)

    def rates(frame: pd.DataFrame) -> dict:
        return alert_rates(model.predict_proba(frame), y_true, classes, thresholds)

    results = [{"shuffled": "none", **rates(features)}]
    for name in names:
        shuffled = features.copy()
        shuffled[name] = rng.permutation(shuffled[name].to_numpy())
        results.append({"shuffled": name, **rates(shuffled)})
    return results


def by_dataset_label(
    proba: np.ndarray,
    dataset_labels: np.ndarray,
    classes: list[str],
    y_true: np.ndarray | None = None,
    thresholds: dict | None = None,
) -> list[dict]:
    """Rows and alerted rows per dataset label (FTP-BruteForce and SSH-Bruteforce are one class).

    With `y_true` also the rows that are given their own class, which is the recall of the label,
    and the rows that raise an alert for their own class. With `thresholds` the alerts follow
    them, and the rows alerted at the default probability are counted next to them.
    """
    predicted = proba.argmax(axis=1)
    alerted = alerted_rows(proba, classes, thresholds)
    at_default = alerted_rows(proba, classes) if thresholds else None
    table = []
    for label in sorted(set(dataset_labels.tolist())):
        rows = dataset_labels == label
        entry = {
            "dataset_label": label,
            "rows": int(rows.sum()),
            "alerted": int(alerted[rows].sum()),
            "share_alerted": float(alerted[rows].mean()),
        }
        if y_true is not None:
            correct = predicted[rows] == y_true[rows]
            entry["own_class"] = int(correct.sum())
            entry["share_own_class"] = float(correct.mean())
            entry["alerted_own_class"] = int((correct & alerted[rows]).sum())
            entry["share_alerted_own_class"] = float((correct & alerted[rows]).mean())
        if at_default is not None:
            entry["alerted_default"] = int(at_default[rows].sum())
            entry["share_alerted_default"] = float(at_default[rows].mean())
        table.append(entry)
    return table


def shortcut_check(
    model, features: pd.DataFrame, y_true: np.ndarray, classes: list[str], thresholds: dict | None = None
) -> list[dict]:
    """Per attack class: is it detected through one feature and one or two thresholds?

    For every class the gain of its own trees is summed per feature. The feature with the most
    gain is then shuffled between the test rows, and the share of the rows of the class that
    still raise an alert is measured.
    """
    benign_index = classes.index(BENIGN)
    booster = model.get_booster()
    rng = np.random.default_rng(RANDOM_STATE)

    def alerted_share(frame: pd.DataFrame, rows: np.ndarray) -> float:
        return float(alerted_rows(model.predict_proba(frame[rows]), classes, thresholds).mean())

    table = []
    for index, name in enumerate(classes):
        rows = y_true == index
        if index == benign_index or not rows.any():
            continue
        gain = feature_gain(booster, len(classes), index)
        if not gain:
            continue
        top = gain[0]
        shuffled = features.copy()
        shuffled[top["feature"]] = rng.permutation(shuffled[top["feature"]].to_numpy())
        table.append(
            {
                "class": name,
                "rows": int(rows.sum()),
                "top_features": [
                    {k: row[k] for k in ("feature", "gain_share", "distinct_thresholds")} for row in gain[:3]
                ],
                "top_feature": top["feature"],
                "top_gain_share": top["gain_share"],
                "top_distinct_thresholds": top["distinct_thresholds"],
                "features_used": len(gain),
                "alerted": alerted_share(features, rows),
                "alerted_top_feature_shuffled": alerted_share(shuffled, rows),
                "single_rule": top["gain_share"] >= SINGLE_RULE_GAIN
                and top["distinct_thresholds"] <= SINGLE_RULE_THRESHOLDS,
            }
        )
    return table


def _optional(value: float | None) -> float | str:
    return "n/a" if value is None else value


def _change(value: float | None, baseline: float | None) -> str:
    return "n/a" if value is None or baseline is None else f"{value - baseline:+.4f}"


def evaluate_xgboost(model_dir: Path, x_test, y_test, dataset_labels=None) -> tuple[dict, list[str]]:
    from xgboost import XGBClassifier

    label_map = read_json(model_dir / "label_map.json")
    classes = [name for name, _ in sorted(label_map.items(), key=lambda item: item[1])]
    known = y_test.isin(classes).to_numpy()
    features = x_test.reindex(columns=read_json(model_dir / "features.json"), fill_value=0.0)[known]
    y_true = y_test[known].map(label_map).to_numpy()

    model = XGBClassifier()
    model.load_model(model_dir / "model.ubj")
    started = time.perf_counter()
    proba = model.predict_proba(features)
    seconds = time.perf_counter() - started
    metrics = xgboost_metrics(proba, y_true, classes)
    thresholds = read_thresholds(model_dir) if BENIGN in classes else {}
    point = None
    if thresholds:
        point = {
            "thresholds": thresholds,
            "default": operating_point(proba, y_true, classes),
            "chosen": operating_point(proba, y_true, classes, thresholds),
        }
        metrics["operating_point"] = point

    matrix = metrics["confusion_matrix"]["matrix"]
    lines = [
        "## Summary",
        "",
        markdown_table(
            ["metric", "value"],
            [
                ["test rows", len(y_true)],
                ["accuracy", metrics["accuracy"]],
                ["macro F1", metrics["macro_f1"]],
                [
                    "benign false-positive rate (benign rows predicted as any attack class)",
                    metrics["benign_false_positive_rate"],
                ],
                [
                    f"benign alert rate (attack class with probability >= {metrics['alert_probability']})",
                    metrics["benign_alert_rate"],
                ],
                *(
                    [
                        [
                            "benign alert rate at the thresholds of the model (the rule of the agent)",
                            point["chosen"]["benign_alert_rate"],
                        ]
                    ]
                    if point
                    else []
                ),
            ],
        ),
        "",
        "## Per class",
        "",
        "The class of a row is its most likely class; no alert threshold is applied here.",
        "",
        markdown_table(
            ["class", "precision", "recall", "F1", "false-positive rate", "support"],
            [
                [name, m["precision"], m["recall"], m["f1"], m["false_positive_rate"], m["support"]]
                for name, m in metrics["per_class"].items()
            ],
        ),
        "",
        "## Confusion matrix",
        "",
        "Rows are the true class, columns the predicted class.",
        "",
        markdown_table(
            ["true / predicted", *classes], [[name, *matrix[i]] for i, name in enumerate(classes)]
        ),
    ]
    if (~known).any():
        lines += [
            "",
            f"{int((~known).sum())} test rows have a class the model was not trained on; not scored.",
        ]

    if point:
        default, chosen = point["default"], point["chosen"]
        lines += [
            "",
            "## Operating point",
            "",
            "The agent raises an alert when the most likely class is an attack class and its probability "
            "is at least the threshold of that class. The thresholds were chosen on a validation split "
            "that was not used to fit the model. `recall` counts the rows that raise an alert for their "
            "own class, `alerted` the rows that raise an alert for any attack class.",
            "",
            markdown_table(
                [
                    "class",
                    "threshold",
                    "test rows",
                    "recall at 0.5",
                    "recall at the threshold",
                    "alerted at 0.5",
                    "alerted at the threshold",
                ],
                [
                    [
                        name,
                        thresholds.get(name, ALERT_PROBABILITY),
                        entry["rows"],
                        entry["recall"],
                        chosen["per_class"][name]["recall"],
                        entry["share_alerted"],
                        chosen["per_class"][name]["share_alerted"],
                    ]
                    for name, entry in default["per_class"].items()
                ],
            ),
            "",
            markdown_table(
                ["benign test rows", "alerted at 0.5", "share", "alerted at the thresholds", "share"],
                [
                    [
                        default["benign_rows"],
                        default["benign_alerted"],
                        default["benign_alert_rate"],
                        chosen["benign_alerted"],
                        chosen["benign_alert_rate"],
                    ]
                ],
            ),
        ]

    gain = feature_gain(model.get_booster())
    metrics["feature_gain"] = gain
    lines += [
        "",
        "## Features the trees rely on",
        "",
        f"The trees split on {len(gain)} of the {features.shape[1]} features. A feature with most of the "
        "gain and one or two distinct thresholds is a single rule.",
        "",
        markdown_table(
            ["feature", "share of total gain", "splits", "distinct thresholds"],
            [
                [row["feature"], row["gain_share"], row["splits"], row["distinct_thresholds"]]
                for row in gain[:GAIN_ROWS]
            ],
        ),
    ]

    if BENIGN in classes:
        shuffled = shuffle_test(
            model, features, y_true, classes, [row["feature"] for row in gain[:SHUFFLE_FEATURES]], thresholds
        )
        metrics["shuffle_test"] = shuffled
        baseline = shuffled[0]
        lines += [
            "",
            "## Shuffle test",
            "",
            f"Each of the {len(shuffled) - 1} features with the most gain is shuffled between the test rows "
            "in turn; the other features stay as they are. `attack rows alerted` is the recall of the "
            f"agent's rule ({alert_rule(thresholds)}), `benign rows alerted` its false-positive rate.",
            "",
            markdown_table(
                [
                    "shuffled feature",
                    "accuracy",
                    "attack rows alerted",
                    "change",
                    "benign rows alerted",
                    "change",
                ],
                [
                    [
                        row["shuffled"],
                        row["accuracy"],
                        _optional(row["attack_alerted"]),
                        _change(row["attack_alerted"], baseline["attack_alerted"]),
                        _optional(row["benign_alerted"]),
                        _change(row["benign_alerted"], baseline["benign_alerted"]),
                    ]
                    for row in shuffled
                ],
            ),
        ]
        check = shortcut_check(model, features, y_true, classes, thresholds)
        metrics["shortcut_check"] = check
        lines += [
            "",
            "## Shortcut check per class",
            "",
            "The gain of the trees of each attack class, and what happens to the detection of that class "
            "when its most important feature is shuffled between the test rows. A class is marked as a "
            f"single rule when one feature carries at least {SINGLE_RULE_GAIN:.2f} of its gain through at "
            f"most {SINGLE_RULE_THRESHOLDS} distinct thresholds.",
            "",
            markdown_table(
                [
                    "class",
                    "test rows",
                    "features with the most gain: share (distinct thresholds)",
                    "features used",
                    "rows alerted",
                    "rows alerted, top feature shuffled",
                    "single rule",
                ],
                [
                    [
                        r["class"],
                        r["rows"],
                        "; ".join(
                            f"{f['feature']} {f['gain_share']:.4f} ({f['distinct_thresholds']})"
                            for f in r["top_features"]
                        ),
                        r["features_used"],
                        r["alerted"],
                        r["alerted_top_feature_shuffled"],
                        "yes" if r["single_rule"] else "no",
                    ]
                    for r in check
                ],
            ),
        ]
        if dataset_labels is not None:
            per_label = by_dataset_label(
                proba, np.asarray(dataset_labels)[known], classes, y_true, thresholds
            )
            metrics["by_dataset_label"] = per_label
            headers = ["dataset label", "rows", "own class", "recall", "alerted", "share alerted"]
            headers += ["alerted with its own class", "share"]
            if thresholds:
                headers += ["alerted at 0.5", "share"]
            table = []
            for r in per_label:
                is_benign = map_label(r["dataset_label"]) == BENIGN
                row = [r["dataset_label"], r["rows"], r["own_class"], r["share_own_class"]]
                row += [r["alerted"], r["share_alerted"]]
                row += ["-", "-"] if is_benign else [r["alerted_own_class"], r["share_alerted_own_class"]]
                if thresholds:
                    row += [r["alerted_default"], r["share_alerted_default"]]
                table.append(row)
            lines += [
                "",
                "## By dataset label",
                "",
                "Per label of the dataset: the rows whose most likely class is their own class (the recall "
                "of the label), the rows that raise an alert for any attack class, and the rows that raise "
                f"an alert for their own class. An alert is raised on {alert_rule(thresholds)}. For "
                "`Benign` the alerted share is the false-positive rate. Precision is defined per class "
                "only, because a prediction names a class and not a dataset label.",
                "",
                markdown_table(headers, table),
            ]
    lines += ["", *speed_section(len(y_true), seconds)]
    return metrics, lines


def evaluate_isolation_forest(model_dir: Path, x_test, y_test, dataset_labels=None) -> tuple[dict, list[str]]:
    model = joblib.load(model_dir / "model.joblib")
    threshold = float(read_json(model_dir / "threshold.json")["threshold"])
    features = x_test.reindex(columns=read_json(model_dir / "features.json"), fill_value=0.0)
    started = time.perf_counter()
    scores = anomaly_scores(model, features)
    seconds = time.perf_counter() - started
    metrics = isolation_forest_metrics(scores, y_test.to_numpy(), threshold)

    by_class = metrics["flagged_share_by_class"]
    lines = [
        "## Summary",
        "",
        markdown_table(
            ["metric", "value"],
            [
                ["test rows", len(y_test)],
                ["anomaly score threshold", metrics["threshold"]],
                ["benign rows flagged", by_class.get("benign", {}).get("share_flagged", 0.0)],
                ["attack rows flagged", metrics["attack_share_flagged"]],
                ["median anomaly score", float(np.median(scores))],
            ],
        ),
        "",
        "## Share of each class flagged as anomaly",
        "",
        markdown_table(
            ["class", "rows", "flagged", "share flagged"],
            [[name, m["rows"], m["flagged"], m["share_flagged"]] for name, m in by_class.items()],
        ),
    ]
    if dataset_labels is not None:
        flagged = np.asarray(scores) > threshold
        labels = np.asarray(dataset_labels)
        per_label = [
            [label, int((labels == label).sum()), int(flagged[labels == label].sum())]
            for label in sorted(set(labels.tolist()))
        ]
        metrics["by_dataset_label"] = [
            {"dataset_label": label, "rows": rows, "flagged": hits, "share_flagged": hits / rows}
            for label, rows, hits in per_label
        ]
        lines += [
            "",
            "## By dataset label",
            "",
            markdown_table(
                ["dataset label", "rows", "flagged", "share flagged"],
                [[label, rows, hits, hits / rows] for label, rows, hits in per_label],
            ),
        ]
    lines += ["", *speed_section(len(y_test), seconds)]
    return metrics, lines


def identical_to_training(processed_dir: Path = PROCESSED_DIR) -> list[dict] | None:
    """Per dataset label: test rows whose feature vector is identical to a training row.

    The dataset holds many flows with exactly the same features. A test row that is a copy of a
    training row says nothing about new traffic, so this share qualifies every other number.
    Returns None for a processed split written without dataset labels.

    When train.parquet marks rows whose feature vector occurs under more than one class, those
    rows were not used to fit the classifier. A test row is then counted as identical only when
    it is a copy of a row that was not marked, and the test rows that are copies of a marked row
    are counted as `left_out`: the classifier has seen no row with their feature vector.
    """
    features = read_feature_list(processed_dir)["features"]
    try:
        train = pd.read_parquet(processed_dir / "train.parquet", columns=features)
        test = pd.read_parquet(processed_dir / "test.parquet", columns=[*features, DATASET_LABEL_COLUMN])
    except (KeyError, ValueError):
        return None
    try:
        marked = pd.read_parquet(processed_dir / "train.parquet", columns=[CONFLICT_COLUMN])
        marked = marked[CONFLICT_COLUMN].to_numpy(dtype=bool)
    except (KeyError, ValueError):
        marked = None
    train_values = np.ascontiguousarray(train.to_numpy(dtype=np.float32))
    seen, left_out = set(), set()
    for i in range(len(train_values)):
        (left_out if marked is not None and marked[i] else seen).add(train_values[i].tobytes())
    test_values = np.ascontiguousarray(test[features].to_numpy(dtype=np.float32))
    keys = [test_values[i].tobytes() for i in range(len(test_values))]
    identical = np.fromiter((key in seen for key in keys), dtype=bool, count=len(keys))
    copies_left_out = np.fromiter((key in left_out for key in keys), dtype=bool, count=len(keys))
    labels = test[DATASET_LABEL_COLUMN].astype(str).to_numpy()
    table = []
    for label in [*sorted(set(labels.tolist())), "all"]:
        rows = np.ones(len(labels), dtype=bool) if label == "all" else labels == label
        entry = {
            "dataset_label": label,
            "rows": int(rows.sum()),
            "identical": int(identical[rows].sum()),
            "share_identical": float(identical[rows].mean()) if rows.any() else 0.0,
        }
        if marked is not None:
            entry["left_out"] = int(copies_left_out[rows].sum())
            entry["share_left_out"] = float(copies_left_out[rows].mean()) if rows.any() else 0.0
        table.append(entry)
    return table


def identical_section(table: list[dict]) -> list[str]:
    headers = ["dataset label", "test rows", "identical to a training row", "share"]
    rows = [[r["dataset_label"], r["rows"], r["identical"], r["share_identical"]] for r in table]
    lines = [
        "## Test rows identical to a training row",
        "",
        "Test rows whose feature vector is exactly the feature vector of at least one training row. "
        "The higher this share, the less the figures above say about traffic the model has not seen.",
    ]
    if table and "left_out" in table[0]:
        headers += ["copy of a training row that was left out", "share"]
        rows = [[*row, r["left_out"], r["share_left_out"]] for row, r in zip(rows, table)]
        lines += [
            "",
            "Training rows whose feature vector occurs under more than one class were left out of the "
            "fitting. They do not count as training rows here. The last two columns count the test rows "
            "that are a copy of such a row: the classifier was fitted on no row with their feature "
            "vector.",
        ]
    return [*lines, "", markdown_table(headers, rows)]


def score_csv(model_dir: Path, csv_path: Path, anomaly_dir: Path | None = None) -> tuple[list[dict], dict]:
    """Score every labelled row of a CICFlowMeter CSV with the model; rows alerted per dataset label.

    The rows are cleaned exactly as for training and put in the feature order of the model. An
    XGBoost row is alerted with the agent's rule (an attack class with a probability of at least
    its threshold in thresholds.json, 0.5 without that file); `right_class` counts the alerted rows
    whose class is the class of their label, and the `_default` counts are the same at 0.5. An
    Isolation Forest row is alerted when its anomaly score is above the threshold of the model. With
    `anomaly_dir` (an Isolation Forest folder, for an XGBoost model) every row is also scored by
    that model: `anomaly` counts the rows it flags and `either` the rows that the agent would
    report, through the classifier or through the anomaly path.
    """
    model_type = model_type_of(model_dir)
    features = read_json(model_dir / "features.json")
    if model_type == XGBOOST:
        from xgboost import XGBClassifier

        label_map = read_json(model_dir / "label_map.json")
        classes = [name for name, _ in sorted(label_map.items(), key=lambda item: item[1])]
        thresholds = read_thresholds(model_dir)
        model = XGBClassifier()
        model.load_model(model_dir / "model.ubj")
    else:
        classes, thresholds = [], {}
        model = joblib.load(model_dir / "model.joblib")
        threshold = float(read_json(model_dir / "threshold.json")["threshold"])
    # the class configuration the model was trained with (written by train_xgboost.py)
    config = read_json(model_dir / "metrics.json") if (model_dir / "metrics.json").exists() else {}
    merged = config.get("merged_classes") or {}
    left_out_labels = {label_key(label) for label in config.get("excluded_labels") or []}

    def known(label: str) -> bool:
        """The model was trained on rows with this label."""
        return model_class(label, merged) in classes and label_key(label) not in left_out_labels

    anomaly = None
    if anomaly_dir is not None:
        if model_type != XGBOOST or model_type_of(anomaly_dir) != ISOLATION_FOREST:
            raise SystemExit("--anomaly-model needs an XGBoost --model and an Isolation Forest folder")
        anomaly = joblib.load(anomaly_dir / "model.joblib")
        anomaly_threshold = float(read_json(anomaly_dir / "threshold.json")["threshold"])
        anomaly_features = read_json(anomaly_dir / "features.json")

    counts: dict[str, dict] = {}
    info = {"rows": 0, "unknown_label_rows": 0, "header_rows": 0}
    for chunk in read_chunks(csv_path):
        cleaned = clean_chunk(chunk, features)
        info["rows"] += len(cleaned.values)
        info["unknown_label_rows"] += sum(cleaned.unknown_labels.values())
        info["header_rows"] += cleaned.header_rows
        if not len(cleaned.values):
            continue
        if model_type == XGBOOST:
            proba = model.predict_proba(pd.DataFrame(cleaned.values, columns=features))
            predicted = proba.argmax(axis=1)
            alerted = alerted_rows(proba, classes, thresholds)
            at_default = alerted_rows(proba, classes)
        else:
            predicted = None
            alerted = at_default = anomaly_scores(model, cleaned.values) > threshold
        if anomaly is not None:
            frame = pd.DataFrame(cleaned.values, columns=features)
            in_order = frame.reindex(columns=anomaly_features, fill_value=0.0)
            flagged = anomaly_scores(anomaly, in_order) > anomaly_threshold
        for label in pd.unique(cleaned.raw_labels):
            rows = cleaned.raw_labels == label
            entry = counts.setdefault(
                label,
                {
                    "rows": 0,
                    "alerted": 0,
                    "right_class": 0,
                    "alerted_default": 0,
                    "right_class_default": 0,
                    "predicted": {},
                    "anomaly": 0,
                    "either": 0,
                },
            )
            entry["rows"] += int(rows.sum())
            entry["alerted"] += int(alerted[rows].sum())
            entry["alerted_default"] += int(at_default[rows].sum())
            own = model_class(label, merged)
            if predicted is not None and own != BENIGN and known(label):
                right = rows & (predicted == classes.index(own))
                entry["right_class"] += int((right & alerted).sum())
                entry["right_class_default"] += int((right & at_default).sum())
            if anomaly is not None:
                entry["anomaly"] += int(flagged[rows].sum())
                entry["either"] += int((alerted[rows] | flagged[rows]).sum())
            if predicted is not None:
                for index, n in zip(*np.unique(predicted[rows], return_counts=True)):
                    name = classes[int(index)]
                    entry["predicted"][name] = entry["predicted"].get(name, 0) + int(n)
    table = [
        {
            "dataset_label": label,
            "attack_type": model_class(label, merged),
            "class_known_to_model": model_type == XGBOOST and known(label),
            "left_out_of_training": label_key(label) in left_out_labels,
            "rows": entry["rows"],
            "alerted": entry["alerted"],
            "share_alerted": entry["alerted"] / entry["rows"] if entry["rows"] else 0.0,
            "right_class": entry["right_class"],
            "alerted_default": entry["alerted_default"],
            "right_class_default": entry["right_class_default"],
            "predicted": entry["predicted"],
            "anomaly": entry["anomaly"],
            "either": entry["either"],
        }
        for label, entry in sorted(counts.items())
    ]
    return table, {
        **info,
        "model_type": model_type,
        "classes": classes,
        "thresholds": thresholds,
        "anomaly_model": anomaly is not None,
    }


def csv_report(model_dir: Path, csv_path: Path, anomaly_dir: Path | None = None) -> list[str]:
    table, info = score_csv(model_dir, csv_path, anomaly_dir)
    metrics_file = model_dir / "metrics.json"
    trained_on = (read_json(metrics_file).get("files") if metrics_file.exists() else None) or ["not recorded"]
    xgboost_model = info["model_type"] == XGBOOST
    thresholds = info["thresholds"]
    headers = ["dataset label", "attack_type", "rows", "alerted", "share alerted"]
    if xgboost_model:
        headers += ["alerted with the right class", "share"]
        if thresholds:
            headers += ["alerted at 0.5", "share", "right class at 0.5", "share"]
        headers += ["class known to the model", "predicted as"]
    if info["anomaly_model"]:
        headers += ["flagged by the Isolation Forest", "share", "alerted by either", "share"]
    rows = []
    for r in table:
        total = r["rows"] or 1
        row = [r["dataset_label"], r["attack_type"], r["rows"], r["alerted"], r["share_alerted"]]
        if xgboost_model:
            # a benign row has no right class to be alerted with, and neither has an unknown one
            scored = r["class_known_to_model"] and r["attack_type"] != BENIGN
            row += [r["right_class"], r["right_class"] / total] if scored else ["-", "-"]
            if thresholds:
                row += [r["alerted_default"], r["alerted_default"] / total]
                row += [r["right_class_default"], r["right_class_default"] / total] if scored else ["-", "-"]
            predicted = ", ".join(f"{name}: {n}" for name, n in sorted(r["predicted"].items()))
            if r["class_known_to_model"]:
                row += ["yes", predicted]
            else:
                row += ["no, label left out of training" if r["left_out_of_training"] else "no", predicted]
        if info["anomaly_model"]:
            row += [r["anomaly"], r["anomaly"] / total, r["either"], r["either"] / total]
        rows.append(row)
    rule = alert_rule(thresholds) if xgboost_model else "an anomaly score above the threshold of the model"
    lines = [
        f"# Scoring of {csv_path.name} with {model_dir.name} ({info['model_type']})",
        "",
        f"Computed by `python ml/evaluate.py --model {model_dir.as_posix()} --csv {csv_path.as_posix()}` "
        f"at {utc_now()}. Every labelled row of the file is scored ({info['rows']} rows); a row is "
        f"alerted on {rule}.",
        "",
        "Files the model was trained on: " + ", ".join(f"`{name}`" for name in trained_on) + ".",
        "",
        "For `Benign` the share alerted is the false-positive rate. For an attack label of a class the "
        "model was not trained on, an alert means the row was taken for one of the classes it knows.",
        "",
        markdown_table(headers, rows),
    ]
    if thresholds:
        listed = ", ".join(f"{name} {value:.4f}" for name, value in thresholds.items())
        lines += ["", f"Thresholds of the model: {listed}."]
    if anomaly_dir is not None:
        lines += [
            "",
            f"Isolation Forest: `{anomaly_dir.name}`. A row is flagged when its anomaly score is above the "
            "threshold of that model; `alerted by either` counts the rows that the classifier or the "
            "Isolation Forest reports.",
        ]
    if info["unknown_label_rows"]:
        lines += ["", f"{info['unknown_label_rows']} rows with a label outside the mapping were not scored."]
    return lines


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", required=True, help="model folder, e.g. ml/models/xgb-2026.11.1")
    p.add_argument(
        "--csv",
        default=None,
        help="score the rows of this CICFlowMeter CSV instead of test.parquet, "
        "for example a capture day the model was not trained on",
    )
    p.add_argument(
        "--anomaly-model",
        default=None,
        help="with --csv and an XGBoost model: an Isolation Forest folder that scores the same rows",
    )
    args = p.parse_args()

    model_dir = Path(args.model)
    if not model_dir.is_dir():
        raise SystemExit(f"{model_dir} is not a folder")
    model_type = model_type_of(model_dir)
    if args.csv:
        csv_path = Path(args.csv)
        if not csv_path.is_file():
            raise SystemExit(f"{csv_path} is not a file")
        anomaly_dir = Path(args.anomaly_model) if args.anomaly_model else None
        if anomaly_dir is not None and not anomaly_dir.is_dir():
            raise SystemExit(f"{anomaly_dir} is not a folder")
        report = csv_report(model_dir, csv_path, anomaly_dir)
        out = model_dir / f"evaluation-{csv_path.stem}.md"
        out.write_text("\n".join(report) + "\n", encoding="utf-8")
        print("\n".join(report))
        print(f"\nwrote {out}")
        return

    x_test, y_test = load_split("test")
    split = read_feature_list()
    evaluate = {XGBOOST: evaluate_xgboost, ISOLATION_FOREST: evaluate_isolation_forest}[model_type]
    _, lines = evaluate(model_dir, x_test, y_test, load_dataset_labels("test"))
    identical = identical_to_training()
    if identical is not None:
        lines += ["", *identical_section(identical)]

    excluded = ", ".join(split["excluded_features"]) or "none"
    report = [
        f"# Evaluation: {model_dir.name} ({model_type})",
        "",
        f"Computed by `python ml/evaluate.py --model {model_dir.as_posix()}` on "
        f"`ml/data/processed/test.parquet` ({len(x_test)} rows, {x_test.shape[1]} features) at {utc_now()}.",
        "",
        f"Processed split: `{split['split']}`. Features excluded when it was prepared: {excluded}.",
        "",
        *lines,
    ]
    out = model_dir / "evaluation.md"
    out.write_text("\n".join(report) + "\n", encoding="utf-8")
    print("\n".join(report))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
