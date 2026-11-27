"""Helpers shared by the ML scripts: paths, class order, the processed split, metrics and tables."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

ML_DIR = Path(__file__).resolve().parent
REPO_ROOT = ML_DIR.parent
DATA_DIR = ML_DIR / "data"
# SENTINELAI_PROCESSED_DIR points the scripts at another folder for the processed split, so that
# two preparations can run at the same time without overwriting each other
PROCESSED_DIR = Path(os.environ.get("SENTINELAI_PROCESSED_DIR") or DATA_DIR / "processed")
MODELS_DIR = ML_DIR / "models"

# classes the classifier can learn, in the order of the attack_type enum (docs/alert_format.md)
CLASS_ORDER = ["benign", "dos", "ddos", "brute_force", "botnet", "port_scan", "web_attack", "infiltration"]
BENIGN = "benign"
TARGET_COLUMN = "attack_type"
DATASET_LABEL_COLUMN = "dataset_label"  # the label of the row in the dataset, before the mapping
# train.parquet only: True for a row whose feature vector occurs under more than one class in the
# training split. Such a row is not used to fit the classifier.
CONFLICT_COLUMN = "conflicting_class"
RANDOM_STATE = 42
# the detection agent raises an XGBoost alert when the predicted class is not benign and its
# probability is at least the threshold of that class; this value is the threshold of a class
# without one, and of every class of a model without thresholds.json
ALERT_PROBABILITY = 0.5
THRESHOLDS_FILE = "thresholds.json"
# share of the benign rows that may raise an alert when the thresholds are chosen
BENIGN_ALERT_BUDGET = 0.005
THRESHOLD_DECIMALS = 4

XGBOOST = "xgboost"
ISOLATION_FOREST = "isolation_forest"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path: Path, obj) -> None:
    Path(path).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def read_feature_list(processed_dir: Path = PROCESSED_DIR) -> dict:
    """feature_list.json: {features, excluded_features, split, dataset, files}."""
    data = read_json(processed_dir / "feature_list.json")
    if isinstance(data, list):  # written before the excluded features and the split were recorded
        data = {"features": data, "excluded_features": [], "split": "random"}
    data.setdefault("files", [])  # written before the files were recorded
    data.setdefault("excluded_classes", [])
    # written before the class configuration of the final model
    data.setdefault("merged_classes", {})
    data.setdefault("excluded_labels", [])
    data.setdefault("benign_sampling", "pooled")
    data.setdefault("drop_conflicts", False)
    return data


def load_split(name: str, processed_dir: Path = PROCESSED_DIR) -> tuple[pd.DataFrame, pd.Series]:
    """Return (features, attack_type) of `train` or `test` written by prepare_dataset.py."""
    path = processed_dir / f"{name}.parquet"
    if not path.exists():
        raise SystemExit(f"{path} not found - run: python ml/prepare_dataset.py")
    frame = pd.read_parquet(path)
    features = read_feature_list(processed_dir)["features"]
    return frame[features], frame[TARGET_COLUMN].astype(str)


def load_dataset_labels(name: str, processed_dir: Path = PROCESSED_DIR) -> pd.Series | None:
    """The dataset label of every row of `train` or `test`, or None for a split written without it."""
    path = processed_dir / f"{name}.parquet"
    try:
        return pd.read_parquet(path, columns=[DATASET_LABEL_COLUMN])[DATASET_LABEL_COLUMN].astype(str)
    except (KeyError, ValueError):  # pyarrow reports a missing column as one of the two
        return None


def load_conflicts(name: str = "train", processed_dir: Path = PROCESSED_DIR) -> np.ndarray | None:
    """Per row of the split: its feature vector occurs under more than one class. None when the
    split was written without this column (no rows are left out of the fitting then)."""
    path = processed_dir / f"{name}.parquet"
    try:
        return pd.read_parquet(path, columns=[CONFLICT_COLUMN])[CONFLICT_COLUMN].to_numpy(dtype=bool)
    except (KeyError, ValueError):  # pyarrow reports a missing column as one of the two
        return None


def model_type_of(model_dir: Path) -> str:
    """xgboost or isolation_forest, from the files a training script wrote into the folder."""
    if (model_dir / "model.ubj").exists():
        return XGBOOST
    if (model_dir / "model.joblib").exists():
        return ISOLATION_FOREST
    raise SystemExit(f"{model_dir} holds neither model.ubj nor model.joblib")


def _ratio(numerator: float, denominator: float) -> float:
    return float(numerator / denominator) if denominator else 0.0


def classification_metrics(y_true: np.ndarray, y_pred: np.ndarray, classes: list[str]) -> dict:
    """Accuracy, macro F1, per-class precision / recall / F1 / FPR and the confusion matrix.

    `y_true` and `y_pred` hold class indices into `classes`. Rows of the matrix are the true
    class, columns the predicted class.
    """
    k = len(classes)
    matrix = np.zeros((k, k), dtype=np.int64)
    np.add.at(matrix, (np.asarray(y_true, dtype=np.int64), np.asarray(y_pred, dtype=np.int64)), 1)
    total = int(matrix.sum())
    per_class = {}
    for i, name in enumerate(classes):
        tp = int(matrix[i, i])
        fp = int(matrix[:, i].sum()) - tp
        fn = int(matrix[i, :].sum()) - tp
        tn = total - tp - fp - fn
        precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
        per_class[name] = {
            "precision": precision,
            "recall": recall,
            "f1": _ratio(2 * precision * recall, precision + recall),
            "false_positive_rate": _ratio(fp, fp + tn),
            "support": tp + fn,
        }
    # a class without test rows has no recall: it is left out of the macro average
    scored = [m["f1"] for m in per_class.values() if m["support"]]
    metrics = {
        "accuracy": _ratio(int(np.trace(matrix)), total),
        "macro_f1": float(np.mean(scored)) if scored else 0.0,
        "classes_without_test_rows": [name for name, m in per_class.items() if not m["support"]],
        "per_class": per_class,
        "confusion_matrix": {"labels": list(classes), "matrix": matrix.tolist()},
    }
    if BENIGN in classes:
        b = classes.index(BENIGN)
        benign_rows = int(matrix[b, :].sum())
        # benign flows that the classifier assigns to any attack class
        metrics["benign_false_positive_rate"] = _ratio(benign_rows - int(matrix[b, b]), benign_rows)
    return metrics


def read_thresholds(model_dir: Path) -> dict[str, float]:
    """Alert probability per class from thresholds.json of a model folder; {} when there is none."""
    path = Path(model_dir) / THRESHOLDS_FILE
    if not path.exists():
        return {}
    return {str(name): float(value) for name, value in read_json(path)["thresholds"].items()}


def alerted_rows(proba: np.ndarray, classes: list[str], thresholds: dict[str, float] | None = None):
    """The agent's alert rule per row: the most likely class is an attack class and its probability
    is at least the threshold of that class (ALERT_PROBABILITY for a class without one)."""
    thresholds = thresholds or {}
    limits = np.array([thresholds.get(name, ALERT_PROBABILITY) for name in classes], dtype=np.float64)
    predicted = np.argmax(proba, axis=1)
    return (predicted != classes.index(BENIGN)) & (np.max(proba, axis=1) >= limits[predicted])


def operating_point(
    proba: np.ndarray, y_true: np.ndarray, classes: list[str], thresholds: dict[str, float] | None = None
) -> dict:
    """What the alert rule does with these rows at the given thresholds.

    Per attack class: the rows that raise an alert, and the rows that raise an alert for their
    own class (the recall of the class at this operating point). For benign: the rows that raise
    an alert, which is the benign alert rate.
    """
    y_true = np.asarray(y_true)
    predicted = np.argmax(proba, axis=1)
    alerted = alerted_rows(proba, classes, thresholds)
    benign = y_true == classes.index(BENIGN)
    per_class = {}
    for index, name in enumerate(classes):
        rows = y_true == index
        if name == BENIGN or not rows.any():
            continue
        right = alerted & rows & (predicted == index)
        per_class[name] = {
            "rows": int(rows.sum()),
            "alerted": int((alerted & rows).sum()),
            "share_alerted": _ratio(int((alerted & rows).sum()), int(rows.sum())),
            "right_class": int(right.sum()),
            "recall": _ratio(int(right.sum()), int(rows.sum())),
        }
    return {
        "benign_rows": int(benign.sum()),
        "benign_alerted": int((alerted & benign).sum()),
        "benign_alert_rate": _ratio(int((alerted & benign).sum()), int(benign.sum())),
        "per_class": per_class,
    }


def choose_thresholds(
    proba: np.ndarray, y_true: np.ndarray, classes: list[str], budget: float = BENIGN_ALERT_BUDGET
) -> dict[str, float]:
    """Alert probability per attack class so that at most `budget` of the benign rows alert.

    A threshold is never below ALERT_PROBABILITY. A benign row stops raising an alert when the
    threshold of the class it is taken for is put above its probability, which also silences the
    attack rows of that class below the threshold. Of all combinations that keep the benign alerts
    within the budget the one that silences the smallest share of the attack rows is returned;
    the share is taken per attack class and summed, so every class weighs the same whatever its
    number of rows. The search is exact: per class the candidate thresholds are the values just
    above a benign alert, and the best combination is found class by class for every number of
    benign alerts still allowed.
    """
    y_true = np.asarray(y_true)
    benign_index = classes.index(BENIGN)
    predicted = np.argmax(proba, axis=1)
    top = np.max(proba, axis=1).astype(np.float64)
    is_benign = y_true == benign_index
    allowed = int(np.floor(budget * int(is_benign.sum())))
    class_rows = np.bincount(y_true.astype(np.int64), minlength=len(classes))
    weight = 1.0 / np.maximum(class_rows[y_true.astype(np.int64)], 1)  # one row's share of its class
    step = 10.0**-THRESHOLD_DECIMALS

    names, options = [], []
    for index, name in enumerate(classes):
        if index == benign_index:
            continue
        alerted = (predicted == index) & (top >= ALERT_PROBABILITY)
        false_alerts = np.sort(top[alerted & is_benign])
        attack = alerted & ~is_benign
        order = np.argsort(top[attack])
        attack_top = top[attack][order]
        lost_below = np.concatenate([[0.0], np.cumsum(weight[attack][order])])
        # the smallest value with THRESHOLD_DECIMALS decimals that is above each benign alert
        candidates = np.unique(np.floor(false_alerts / step + 1e-9) * step + step)
        choices = [(ALERT_PROBABILITY, len(false_alerts), 0.0)]
        for value in candidates:
            value = round(float(value), THRESHOLD_DECIMALS)
            remaining = len(false_alerts) - int(np.searchsorted(false_alerts, value, side="left"))
            lost = float(lost_below[np.searchsorted(attack_top, value, side="left")])
            choices.append((value, remaining, lost))
        names.append(name)
        options.append(choices)

    # best[benign alerts kept so far] = (recall lost, thresholds chosen so far)
    best: dict[int, tuple[float, tuple]] = {0: (0.0, ())}
    for choices in options:
        following: dict[int, tuple[float, tuple]] = {}
        for kept, (lost, chosen) in best.items():
            for value, remaining, loss in choices:
                total = kept + remaining
                if total > allowed:
                    continue
                if total not in following or lost + loss < following[total][0]:
                    following[total] = (lost + loss, (*chosen, value))
        best = following
    _, chosen = min(best.values(), key=lambda entry: (entry[0], sum(entry[1])))
    return dict(zip(names, chosen))


def xgboost_metrics(proba: np.ndarray, y_true: np.ndarray, classes: list[str]) -> dict:
    """Metrics of the argmax prediction plus the false-positive rate of the default alert rule."""
    y_pred = np.argmax(proba, axis=1)
    metrics = classification_metrics(y_true, y_pred, classes)
    if BENIGN in classes:
        benign = np.asarray(y_true) == classes.index(BENIGN)
        alerted = alerted_rows(proba, classes)
        metrics["alert_probability"] = ALERT_PROBABILITY
        metrics["benign_alert_rate"] = _ratio(int((alerted & benign).sum()), int(benign.sum()))
    return metrics


def anomaly_scores(model, features) -> np.ndarray:
    """Isolation Forest anomaly score in (0, 1]; higher means more anomalous."""
    return -model.score_samples(np.asarray(features, dtype=np.float32))


def isolation_forest_metrics(scores: np.ndarray, labels: np.ndarray, threshold: float) -> dict:
    """Share of each class whose anomaly score is above the threshold."""
    labels = np.asarray(labels)
    flagged = np.asarray(scores) > threshold
    order = [c for c in CLASS_ORDER if c in set(labels)] + sorted(set(labels) - set(CLASS_ORDER))
    per_class = {}
    for name in order:
        rows = labels == name
        per_class[name] = {
            "rows": int(rows.sum()),
            "flagged": int((flagged & rows).sum()),
            "share_flagged": _ratio(int((flagged & rows).sum()), int(rows.sum())),
        }
    attacks = labels != BENIGN
    return {
        "threshold": float(threshold),
        "flagged_share_by_class": per_class,
        "attack_rows": int(attacks.sum()),
        "attack_share_flagged": _ratio(int((flagged & attacks).sum()), int(attacks.sum())),
    }


def markdown_table(headers: list[str], rows: list[list]) -> str:
    def cell(value) -> str:
        return f"{value:.4f}" if isinstance(value, float) else str(value)

    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return "\n".join(lines)


def text_table(headers: list[str], rows: list[list]) -> str:
    """Fixed-width table for console output."""

    def cell(value) -> str:
        return f"{value:.4f}" if isinstance(value, float) else str(value)

    body = [[cell(v) for v in row] for row in rows]
    widths = [
        max(len(str(h)), *(len(r[i]) for r in body)) if body else len(str(h)) for i, h in enumerate(headers)
    ]
    lines = ["  ".join(str(h).ljust(w) for h, w in zip(headers, widths)), "  ".join("-" * w for w in widths)]
    lines += ["  ".join(c.ljust(w) for c, w in zip(row, widths)) for row in body]
    return "\n".join(lines)
