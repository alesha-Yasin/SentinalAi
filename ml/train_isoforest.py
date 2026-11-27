"""Train the Isolation Forest on benign flows and save model + threshold.

usage: python ml/train_isoforest.py --version iso-2026.11.1

Fits on the benign rows of train.parquet only. The anomaly score is -score_samples (0..1, higher
is more anomalous); the threshold is the score that 1% of the benign test rows exceed. Writes
model.joblib, threshold.json, features.json and metrics.json into ml/models/<version>/.
"""

import argparse
import time

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

from mlcommon import (
    BENIGN,
    ISOLATION_FOREST,
    MODELS_DIR,
    RANDOM_STATE,
    anomaly_scores,
    isolation_forest_metrics,
    load_split,
    read_feature_list,
    text_table,
    utc_now,
    write_json,
)

PARAMS = {"n_estimators": 200, "contamination": 0.01}
BENIGN_FLAG_RATE = 0.01


def summary_rows(metrics: dict) -> list[list]:
    return [
        [name, m["rows"], m["flagged"], m["share_flagged"]]
        for name, m in metrics["flagged_share_by_class"].items()
    ]


def print_summary(version: str, metrics: dict) -> None:
    print(f"\nIsolation Forest {version} on the test split (threshold {metrics['threshold']:.4f})")
    print(text_table(["class", "rows", "flagged", "share flagged"], summary_rows(metrics)))
    print(f"\nattack rows flagged as anomaly  {metrics['attack_share_flagged']:.4f}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", required=True, help="model version, e.g. iso-2026.11.1")
    args = p.parse_args()

    x_train, y_train = load_split("train")
    x_test, y_test = load_split("test")
    benign_train = x_train[(y_train == BENIGN).to_numpy()]
    benign_test = x_test[(y_test == BENIGN).to_numpy()]
    if benign_train.empty or benign_test.empty:
        raise SystemExit("no benign rows in the processed split")
    split = read_feature_list()

    print(f"training on {len(benign_train)} benign rows, {x_train.shape[1]} features")
    model = IsolationForest(**PARAMS, random_state=RANDOM_STATE, n_jobs=-1)
    started = time.perf_counter()
    # plain arrays: the agent scores arrays built from features.json, not data frames
    model.fit(benign_train.to_numpy(dtype=np.float32))
    train_seconds = time.perf_counter() - started

    threshold = float(np.quantile(anomaly_scores(model, benign_test), 1 - BENIGN_FLAG_RATE))
    metrics = isolation_forest_metrics(anomaly_scores(model, x_test), y_test.to_numpy(), threshold)

    out = MODELS_DIR / args.version
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "model.joblib", compress=3)
    write_json(out / "features.json", list(x_train.columns))
    write_json(
        out / "threshold.json",
        {
            "threshold": threshold,
            "score": "-score_samples: 0..1, higher is more anomalous; a flow is flagged above the threshold",
            "benign_flag_rate": BENIGN_FLAG_RATE,
            "chosen_on": "benign rows of test.parquet",
        },
    )
    write_json(
        out / "metrics.json",
        {
            "model_type": ISOLATION_FOREST,
            "version": args.version,
            "trained_at": utc_now(),
            "params": {**PARAMS, "random_state": RANDOM_STATE},
            "train_rows": len(benign_train),
            "test_rows": len(x_test),
            "features": x_train.shape[1],
            "excluded_features": split["excluded_features"],
            "split": split["split"],
            "files": split["files"],
            "excluded_classes": split["excluded_classes"],
            "train_seconds": round(train_seconds, 1),
            **metrics,
        },
    )
    print_summary(args.version, metrics)
    print(f"\nsaved model.joblib, threshold.json, features.json and metrics.json to {out}")


if __name__ == "__main__":
    main()
