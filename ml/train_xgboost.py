"""Train the XGBoost multi-class classifier and save model + metrics.json.

usage: python ml/train_xgboost.py --version xgb-2026.11.1 [--validation-size 0.125]

Reads ml/data/processed/{train,test}.parquet and writes model.ubj, features.json, label_map.json,
thresholds.json and metrics.json into ml/models/<version>/.

A validation split is held out of train.parquet (12.5% of its rows, stratified by dataset label)
and is not used to fit the model. On it the alert probability of every attack class is chosen so
that at most 0.5% of the benign rows raise an alert; the detection agent reads these values from
thresholds.json. With --validation-size 0 the model is fitted on all of train.parquet and no
thresholds are written: the agent then alerts at a probability of 0.5, as it did up to
xgb-2026.11.4.

Training rows that prepare_dataset.py marked because their feature vector occurs under more than
one class are not used to fit the model. They stay in the validation split.
"""

import argparse
import time
from collections import Counter

import numpy as np
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from mlcommon import (
    ALERT_PROBABILITY,
    BENIGN,
    BENIGN_ALERT_BUDGET,
    CLASS_ORDER,
    MODELS_DIR,
    RANDOM_STATE,
    THRESHOLDS_FILE,
    XGBOOST,
    choose_thresholds,
    load_conflicts,
    load_dataset_labels,
    load_split,
    operating_point,
    read_feature_list,
    text_table,
    utc_now,
    write_json,
    xgboost_metrics,
)

PARAMS = {
    "objective": "multi:softprob",
    "tree_method": "hist",
    "n_estimators": 300,
    "max_depth": 8,
    "learning_rate": 0.1,
}
VALIDATION_SIZE = 0.125  # of train.parquet: a tenth of the prepared rows with the 80/20 split


def validation_split(strata: np.ndarray, size: float) -> tuple[np.ndarray, np.ndarray]:
    """Indices of the rows the model is fitted on and of the validation rows.

    Stratified by `strata` (the dataset label of every row), so every label is in both parts. A
    label with a single row cannot be in both: it is used for fitting.
    """
    values, counts = np.unique(strata, return_counts=True)
    single = np.isin(strata, values[counts < 2])
    rows = np.flatnonzero(~single)
    fit, validation = train_test_split(rows, test_size=size, stratify=strata[rows], random_state=RANDOM_STATE)
    return np.sort(np.concatenate([fit, np.flatnonzero(single)])), np.sort(validation)


def train(
    x_train, target, strata, x_test, y_true, classes: list[str], validation_size: float, conflicts=None
) -> dict:
    """Fit the classifier and, with a validation split, choose the alert thresholds on it.

    `target` and `y_true` hold class indices into `classes`; `strata` is the dataset label of
    every training row. `conflicts` marks the training rows whose feature vector occurs under
    more than one class: they are left out of the fitting and stay in the validation split.
    Returns the model, its metrics on the test rows, the thresholds ({} without a validation
    split) and the rows used for fitting, for validation and left out.
    """
    fit_rows, validation_rows = np.arange(len(x_train)), np.array([], dtype=np.int64)
    if validation_size:
        fit_rows, validation_rows = validation_split(np.asarray(strata), validation_size)
    left_out_rows = np.array([], dtype=np.int64)
    if conflicts is not None:
        marked = np.asarray(conflicts, dtype=bool)[fit_rows]
        left_out_rows, fit_rows = fit_rows[marked], fit_rows[~marked]
    # num_class is passed explicitly: with two classes XGBoost does not set it for multi:softprob
    model = XGBClassifier(**PARAMS, num_class=len(classes), random_state=RANDOM_STATE)
    started = time.perf_counter()
    model.fit(x_train.iloc[fit_rows], target[fit_rows])
    train_seconds = time.perf_counter() - started

    test_proba = model.predict_proba(x_test)
    metrics = xgboost_metrics(test_proba, y_true, classes)
    thresholds: dict[str, float] = {}
    if len(validation_rows):
        validation_proba = model.predict_proba(x_train.iloc[validation_rows])
        validation_true = target[validation_rows]
        thresholds = choose_thresholds(validation_proba, validation_true, classes)
        metrics["operating_point"] = {
            "benign_alert_budget": BENIGN_ALERT_BUDGET,
            "validation_rows": len(validation_rows),
            "validation_benign_rows": int((validation_true == classes.index(BENIGN)).sum()),
            "thresholds": thresholds,
            "validation": {
                "default": operating_point(validation_proba, validation_true, classes),
                "chosen": operating_point(validation_proba, validation_true, classes, thresholds),
            },
            "test": {
                "default": operating_point(test_proba, y_true, classes),
                "chosen": operating_point(test_proba, y_true, classes, thresholds),
            },
        }
    return {
        "model": model,
        "metrics": metrics,
        "thresholds": thresholds,
        "fit_rows": fit_rows,
        "validation_rows": validation_rows,
        "left_out_rows": left_out_rows,
        "train_seconds": train_seconds,
    }


def summary_rows(metrics: dict) -> list[list]:
    return [
        [name, m["precision"], m["recall"], m["f1"], m["support"]] for name, m in metrics["per_class"].items()
    ]


def operating_point_rows(point: dict) -> list[list]:
    """One row per attack class: its threshold and what the test rows do at 0.5 and at that value."""
    default, chosen = point["test"]["default"]["per_class"], point["test"]["chosen"]["per_class"]
    return [
        [
            name,
            point["thresholds"].get(name, ALERT_PROBABILITY),
            default[name]["rows"],
            default[name]["recall"],
            chosen[name]["recall"],
            default[name]["share_alerted"],
            chosen[name]["share_alerted"],
        ]
        for name in default
    ]


def print_summary(version: str, metrics: dict) -> None:
    print(f"\nXGBoost {version} on the test split")
    print(text_table(["class", "precision", "recall", "f1", "support"], summary_rows(metrics)))
    print(f"\naccuracy                    {metrics['accuracy']:.4f}")
    print(f"macro F1                    {metrics['macro_f1']:.4f}")
    print(f"benign false-positive rate  {metrics['benign_false_positive_rate']:.4f}")
    print(
        f"benign alert rate           {metrics['benign_alert_rate']:.4f}"
        f"   (attack class with probability >= {metrics['alert_probability']})"
    )
    point = metrics.get("operating_point")
    if point:
        print(
            f"\nOperating point: thresholds chosen on {point['validation_rows']} validation rows so that at "
            f"most {point['benign_alert_budget']:.2%} of the benign rows alert"
        )
        print(
            text_table(
                [
                    "class",
                    "threshold",
                    "test rows",
                    "recall at 0.5",
                    "recall at threshold",
                    "alerted at 0.5",
                    "alerted at threshold",
                ],
                operating_point_rows(point),
            )
        )
        for part in ("validation", "test"):
            print(
                f"benign alert rate, {part:10}  at 0.5: {point[part]['default']['benign_alert_rate']:.4f}"
                f"   at the thresholds: {point[part]['chosen']['benign_alert_rate']:.4f}"
            )


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", required=True, help="model version, e.g. xgb-2026.11.1")
    p.add_argument(
        "--validation-size",
        type=float,
        default=VALIDATION_SIZE,
        help="share of train.parquet held out to choose the alert thresholds; 0 = fit on every row "
        "and write no thresholds (default: %(default)s)",
    )
    args = p.parse_args()
    if not 0 <= args.validation_size < 1:
        raise SystemExit("--validation-size must be at least 0 and below 1")

    x_train, y_train = load_split("train")
    x_test, y_test = load_split("test")
    present = set(y_train)
    if unknown := sorted(present - set(CLASS_ORDER)):
        raise SystemExit(f"labels outside the attack_type enum in train.parquet: {unknown}")
    classes = [c for c in CLASS_ORDER if c in present]
    if "benign" not in classes or len(classes) < 2:
        raise SystemExit(f"need benign and at least one attack class to train, found: {classes}")
    label_map = {name: index for index, name in enumerate(classes)}
    known = y_test.isin(classes).to_numpy()
    if not known.all():
        # an ordered split can put a class only in the test part
        print(f"{int((~known).sum())} test rows have a class with no training rows: not scored")
        x_test, y_test = x_test[known], y_test[known]
    if x_test.empty:
        raise SystemExit("no test rows of a trained class in test.parquet")
    split = read_feature_list()

    labels = load_dataset_labels("train")
    strata = y_train.to_numpy() if labels is None else labels.to_numpy()
    conflicts = load_conflicts("train")
    print(f"training: {len(x_train)} rows in train.parquet, {x_train.shape[1]} features, classes: {classes}")
    result = train(
        x_train,
        y_train.map(label_map).to_numpy(),
        strata,
        x_test,
        y_test.map(label_map).to_numpy(),
        classes,
        args.validation_size,
        conflicts,
    )
    model, metrics, thresholds = result["model"], result["metrics"], result["thresholds"]
    fit_rows, validation_rows, train_seconds = (
        result["fit_rows"],
        result["validation_rows"],
        result["train_seconds"],
    )
    left_out_rows = result["left_out_rows"]
    left_out_by_label = dict(sorted(Counter(strata[left_out_rows].tolist()).items()))
    print(f"fitted on {len(fit_rows)} rows, {len(validation_rows)} rows held out for validation")
    if conflicts is not None:
        print(
            f"{len(left_out_rows)} training rows left out of the fitting: their feature vector occurs "
            f"under more than one class ({left_out_by_label})"
        )

    out = MODELS_DIR / args.version
    out.mkdir(parents=True, exist_ok=True)
    if len(validation_rows):
        point = metrics["operating_point"]
        write_json(
            out / THRESHOLDS_FILE,
            {
                "thresholds": thresholds,
                "default": ALERT_PROBABILITY,
                "rule": "an alert is raised when the most likely class is an attack class and its "
                "probability is at least the threshold of that class",
                "benign_alert_budget": BENIGN_ALERT_BUDGET,
                "chosen_on": f"{point['validation_rows']} validation rows held out of train.parquet "
                f"({point['validation_benign_rows']} benign), not used to fit the model",
            },
        )
    elif (out / THRESHOLDS_FILE).exists():
        (out / THRESHOLDS_FILE).unlink()  # thresholds of an earlier model in this folder

    model.save_model(out / "model.ubj")
    write_json(out / "features.json", list(x_train.columns))
    write_json(out / "label_map.json", label_map)
    write_json(
        out / "metrics.json",
        {
            "model_type": XGBOOST,
            "version": args.version,
            "trained_at": utc_now(),
            "params": {**PARAMS, "random_state": RANDOM_STATE},
            "train_rows": len(fit_rows),
            "validation_rows": len(validation_rows),
            "left_out_conflicting_rows": len(left_out_rows),
            "left_out_conflicting_by_label": left_out_by_label,
            "test_rows": len(x_test),
            "features": x_train.shape[1],
            "excluded_features": split["excluded_features"],
            "split": split["split"],
            "files": split["files"],
            "excluded_classes": split["excluded_classes"],
            "merged_classes": split["merged_classes"],
            "excluded_labels": split["excluded_labels"],
            "benign_sampling": split["benign_sampling"],
            "drop_conflicts": split["drop_conflicts"],
            "train_seconds": round(train_seconds, 1),
            **metrics,
        },
    )
    print_summary(args.version, metrics)
    written = "model.ubj, features.json, label_map.json" + (
        f", {THRESHOLDS_FILE}" if len(validation_rows) else ""
    )
    print(f"\nsaved {written} and metrics.json to {out}")


if __name__ == "__main__":
    main()
