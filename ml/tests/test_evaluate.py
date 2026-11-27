"""The shortcut diagnostics of evaluate.py, on a tiny model where one feature is the whole rule."""

import json

import numpy as np
import pandas as pd
import pytest
from xgboost import XGBClassifier

from evaluate import (
    alert_rates,
    by_dataset_label,
    csv_report,
    evaluate_xgboost,
    feature_gain,
    identical_to_training,
    score_csv,
    shortcut_check,
    shuffle_test,
)
from mlcommon import classification_metrics, load_dataset_labels, read_feature_list

FEATURES = ["rule", "noise_a", "noise_b"]
CLASSES = ["benign", "brute_force"]


def rows(n: int, seed: int) -> tuple[pd.DataFrame, np.ndarray]:
    """`rule` is 40 for attack rows and 20 for benign ones; the other two features are noise."""
    rng = np.random.default_rng(seed)
    y = np.repeat([0, 1], n)
    frame = pd.DataFrame(
        {
            "rule": np.where(y == 1, 40.0, 20.0),
            "noise_a": rng.normal(0, 1, 2 * n),
            "noise_b": rng.normal(5, 2, 2 * n),
        },
        dtype=np.float32,
    )
    return frame, y


@pytest.fixture(scope="module")
def model():
    x, y = rows(300, seed=1)
    classifier = XGBClassifier(
        objective="multi:softprob", num_class=2, tree_method="hist", n_estimators=10, max_depth=3
    )
    return classifier.fit(x, y)


def test_feature_gain_shows_a_single_rule(model):
    table = feature_gain(model.get_booster())
    top = table[0]
    assert top["feature"] == "rule"
    assert top["gain_share"] > 0.99
    assert top["distinct_thresholds"] == 1
    assert top["splits"] >= 10
    assert sum(row["gain_share"] for row in table) == pytest.approx(1.0)


def test_alert_rates():
    proba = np.array([[0.9, 0.1], [0.4, 0.6], [0.2, 0.8], [0.7, 0.3]])
    y_true = np.array([0, 0, 1, 1])
    rates = alert_rates(proba, y_true, CLASSES)
    assert rates == {"accuracy": 0.5, "attack_alerted": 0.5, "benign_alerted": 0.5}
    only_benign = alert_rates(proba[:2], y_true[:2], CLASSES)
    # a threshold of 0.7 for the attack class: the benign row at 0.6 no longer alerts
    strict = alert_rates(proba, y_true, CLASSES, {"brute_force": 0.7})
    assert strict == {"accuracy": 0.5, "attack_alerted": 0.5, "benign_alerted": 0.0}
    assert only_benign["attack_alerted"] is None and only_benign["benign_alerted"] == 0.5


def test_shuffling_the_rule_breaks_the_model_and_shuffling_noise_does_not(model):
    x, y = rows(200, seed=2)
    baseline, rule, noise = shuffle_test(model, x, y, CLASSES, ["rule", "noise_a"])
    assert baseline == {"shuffled": "none", "accuracy": 1.0, "attack_alerted": 1.0, "benign_alerted": 0.0}
    assert rule["shuffled"] == "rule"
    assert 0.3 < rule["attack_alerted"] < 0.7 and 0.3 < rule["benign_alerted"] < 0.7
    assert noise["attack_alerted"] == 1.0 and noise["benign_alerted"] == 0.0
    assert shuffle_test(model, x, y, CLASSES, ["rule"])[1] == rule  # the shuffle is seeded


def test_by_dataset_label(model):
    x, y = rows(100, seed=3)
    labels = np.array(["Benign"] * 100 + ["FTP-BruteForce"] * 60 + ["SSH-Bruteforce"] * 40, dtype=object)
    table = by_dataset_label(model.predict_proba(x), labels, CLASSES)
    assert table == [
        {"dataset_label": "Benign", "rows": 100, "alerted": 0, "share_alerted": 0.0},
        {"dataset_label": "FTP-BruteForce", "rows": 60, "alerted": 60, "share_alerted": 1.0},
        {"dataset_label": "SSH-Bruteforce", "rows": 40, "alerted": 40, "share_alerted": 1.0},
    ]


def test_evaluate_xgboost_reports_the_diagnostics(model, tmp_path):
    model.save_model(tmp_path / "model.ubj")
    (tmp_path / "features.json").write_text(json.dumps(FEATURES))
    (tmp_path / "label_map.json").write_text(json.dumps({"benign": 0, "brute_force": 1}))
    x, y = rows(100, seed=4)
    labels = pd.Series(["Benign"] * 100 + ["FTP-BruteForce"] * 100)
    metrics, lines = evaluate_xgboost(tmp_path, x, pd.Series(np.array(CLASSES)[y]), labels)
    report = "\n".join(lines)
    assert metrics["accuracy"] == 1.0
    assert metrics["feature_gain"][0]["feature"] == "rule"
    assert [row["shuffled"] for row in metrics["shuffle_test"]][:2] == ["none", "rule"]
    assert [row["dataset_label"] for row in metrics["by_dataset_label"]] == ["Benign", "FTP-BruteForce"]
    for heading in ("## Features the trees rely on", "## Shuffle test", "## By dataset label"):
        assert heading in report
    assert "| rule | 1.0000 |" in report or "| rule | 0.99" in report


def test_macro_f1_ignores_a_class_without_test_rows():
    y_true = np.array([0, 0, 0, 0])
    y_pred = np.array([0, 0, 0, 1])  # one benign row predicted as the attack class
    metrics = classification_metrics(y_true, y_pred, CLASSES)
    assert metrics["classes_without_test_rows"] == ["brute_force"]
    assert metrics["per_class"]["brute_force"]["support"] == 0
    assert metrics["macro_f1"] == pytest.approx(metrics["per_class"]["benign"]["f1"])
    assert metrics["benign_false_positive_rate"] == 0.25
    both = classification_metrics(np.array([0, 1]), np.array([0, 1]), CLASSES)
    assert both["classes_without_test_rows"] == [] and both["macro_f1"] == 1.0


def test_feature_list_written_before_the_exclusion_is_still_read(tmp_path):
    (tmp_path / "feature_list.json").write_text(json.dumps(["Dst Port", "Flow Duration"]))
    assert read_feature_list(tmp_path) == {
        "features": ["Dst Port", "Flow Duration"],
        "excluded_features": [],
        "split": "random",
        "files": [],
        "excluded_classes": [],
        "merged_classes": {},
        "excluded_labels": [],
        "benign_sampling": "pooled",
        "drop_conflicts": False,
    }
    pd.DataFrame({"Dst Port": [80.0], "attack_type": ["benign"]}).to_parquet(tmp_path / "test.parquet")
    assert load_dataset_labels("test", tmp_path) is None


def test_identical_to_training_counts_copies_per_dataset_label(tmp_path):
    (tmp_path / "feature_list.json").write_text(json.dumps({"features": ["a", "b"], "excluded_features": []}))
    train = pd.DataFrame({"a": [1.0, 2.0, 3.0], "b": [1.0, 2.0, 3.0]}, dtype=np.float32)
    train["attack_type"], train["dataset_label"] = "benign", "Benign"
    train.to_parquet(tmp_path / "train.parquet")
    test = pd.DataFrame({"a": [1.0, 9.0, 2.0, 2.0, 3.0], "b": [1.0, 9.0, 2.0, 7.0, 3.0]}, dtype=np.float32)
    test["attack_type"] = ["benign", "benign", "brute_force", "brute_force", "brute_force"]
    test["dataset_label"] = ["Benign", "Benign", "FTP-BruteForce", "FTP-BruteForce", "SSH-Bruteforce"]
    test.to_parquet(tmp_path / "test.parquet")
    assert identical_to_training(tmp_path) == [
        {"dataset_label": "Benign", "rows": 2, "identical": 1, "share_identical": 0.5},
        {"dataset_label": "FTP-BruteForce", "rows": 2, "identical": 1, "share_identical": 0.5},
        {"dataset_label": "SSH-Bruteforce", "rows": 1, "identical": 1, "share_identical": 1.0},
        {"dataset_label": "all", "rows": 5, "identical": 3, "share_identical": 0.6},
    ]
    test.drop(columns=["dataset_label"]).to_parquet(tmp_path / "test.parquet")
    assert identical_to_training(tmp_path) is None  # a split written without dataset labels


@pytest.fixture()
def other_day(tmp_path):
    """A raw CSV of another capture: benign rows, a class the model knows and one it does not."""
    labels = ["Benign"] * 6 + ["FTP-BruteForce"] * 3 + ["DoS attacks-Hulk"] * 2 + ["Heartbleed"]
    frame = pd.DataFrame(
        {
            "Dst Port": 80,
            "rule": [
                20,
                20,
                20,
                20,
                20,
                40,
                40,
                40,
                40,
                40,
                20,
                40,
            ],  # the sixth benign row looks like an attack
            "noise_a": 0.0,
            "noise_b": 5.0,
            "Timestamp": "15/02/2018 08:00:00",
            "Label": labels,
        }
    )
    path = tmp_path / "other-day.csv"
    frame.to_csv(path, index=False)
    return path


def save_model(model, folder):
    folder.mkdir()
    model.save_model(folder / "model.ubj")
    (folder / "features.json").write_text(json.dumps(FEATURES))
    (folder / "label_map.json").write_text(json.dumps({"benign": 0, "brute_force": 1}))
    (folder / "metrics.json").write_text(json.dumps({"version": folder.name, "files": ["day1.csv"]}))
    return folder


def test_score_csv_reports_alerts_per_dataset_label(model, other_day, tmp_path):
    folder = save_model(model, tmp_path / "xgb-test")
    table, info = score_csv(folder, other_day)
    assert info["rows"] == 11 and info["unknown_label_rows"] == 1
    by_label = {row["dataset_label"]: row for row in table}
    assert by_label["Benign"]["rows"] == 6 and by_label["Benign"]["alerted"] == 1
    assert by_label["Benign"]["share_alerted"] == pytest.approx(1 / 6)
    assert by_label["Benign"]["predicted"] == {"benign": 5, "brute_force": 1}
    assert by_label["FTP-BruteForce"]["alerted"] == 3 and by_label["FTP-BruteForce"]["class_known_to_model"]
    # a class the model was not trained on: the rows are taken for a class it knows, or for benign
    hulk = by_label["DoS attacks-Hulk"]
    assert (hulk["attack_type"], hulk["class_known_to_model"]) == ("dos", False)
    assert hulk["rows"] == 2 and hulk["alerted"] == 1

    report = "\n".join(csv_report(folder, other_day))
    assert "Files the model was trained on: `day1.csv`." in report
    assert "| Benign | benign | 6 | 1 | 0.1667 | - | - | yes | benign: 5, brute_force: 1 |" in report
    assert "| FTP-BruteForce | brute_force | 3 | 3 | 1.0000 | 3 | 1.0000 | yes | brute_force: 3 |" in report
    # the right class is counted for a class the model knows only
    assert by_label["FTP-BruteForce"]["right_class"] == 3 and hulk["right_class"] == 0
    assert info["thresholds"] == {} and "Thresholds of the model" not in report
    assert "1 rows with a label outside the mapping were not scored." in report


def test_score_csv_with_an_isolation_forest(other_day, tmp_path):
    import joblib
    from sklearn.ensemble import IsolationForest

    folder = tmp_path / "iso-test"
    folder.mkdir()
    rng = np.random.default_rng(0)
    train = np.column_stack([rng.normal(20, 1, 300), rng.normal(0, 1, 300), rng.normal(5, 1, 300)])
    forest = IsolationForest(n_estimators=50, random_state=0).fit(train.astype(np.float32))
    threshold = float(np.median(-forest.score_samples(train.astype(np.float32))))
    joblib.dump(forest, folder / "model.joblib")
    (folder / "features.json").write_text(json.dumps(FEATURES))
    (folder / "threshold.json").write_text(json.dumps({"threshold": threshold}))

    table, info = score_csv(folder, other_day)
    assert info["model_type"] == "isolation_forest" and info["rows"] == 11
    # the same rows scored directly: the per-label counts of the report must match
    frame = pd.read_csv(other_day)
    flagged = -forest.score_samples(frame[FEATURES].to_numpy(dtype=np.float32)) > threshold
    for row in table:
        rows = (frame["Label"] == row["dataset_label"]).to_numpy()
        assert (row["rows"], row["alerted"]) == (int(rows.sum()), int(flagged[rows].sum()))
        assert row["predicted"] == {}
    assert [row["dataset_label"] for row in table] == ["Benign", "DoS attacks-Hulk", "FTP-BruteForce"]
    assert sum(row["alerted"] for row in table) > 0


def test_by_dataset_label_reports_the_rows_given_their_own_class():
    #                benign  dos  brute_force
    proba = np.array([[0.9, 0.05, 0.05], [0.2, 0.7, 0.1], [0.1, 0.8, 0.1], [0.1, 0.2, 0.7], [0.6, 0.3, 0.1]])
    y_true = np.array([0, 1, 2, 2, 2])
    labels = np.array(["Benign", "DoS attacks-Hulk", "FTP-BruteForce", "FTP-BruteForce", "FTP-BruteForce"])
    classes = ["benign", "dos", "brute_force"]
    table = {row["dataset_label"]: row for row in by_dataset_label(proba, labels, classes, y_true)}
    # one FTP row is taken for dos: it raises an alert but is not given its own class
    assert (table["FTP-BruteForce"]["alerted"], table["FTP-BruteForce"]["own_class"]) == (2, 1)
    assert table["FTP-BruteForce"]["share_own_class"] == pytest.approx(1 / 3)
    assert (table["Benign"]["alerted"], table["Benign"]["own_class"]) == (0, 1)
    assert table["DoS attacks-Hulk"]["share_own_class"] == 1.0
    # alerted for its own class: the FTP row taken for dos alerts, but for the wrong class
    assert table["FTP-BruteForce"]["alerted_own_class"] == 1
    assert "alerted_default" not in table["FTP-BruteForce"]  # no thresholds: one operating point

    # with thresholds the alerts follow them and the count at 0.5 is kept next to them
    strict = by_dataset_label(proba, labels, classes, y_true, {"dos": 0.75, "brute_force": 0.75})
    strict = {row["dataset_label"]: row for row in strict}
    assert (strict["DoS attacks-Hulk"]["alerted"], strict["DoS attacks-Hulk"]["alerted_default"]) == (0, 1)
    ftp = strict["FTP-BruteForce"]
    assert (ftp["alerted"], ftp["alerted_own_class"], ftp["alerted_default"]) == (1, 0, 2)
    assert ftp["own_class"] == 1  # the most likely class does not depend on the thresholds


@pytest.fixture(scope="module")
def three_class_model():
    """dos is one threshold on `rule`; brute_force needs `noise_a` and `noise_b` together."""
    rng = np.random.default_rng(5)
    n = 400
    frame = pd.DataFrame(
        {
            "rule": np.where(np.arange(3 * n) < n, 80.0, 20.0),
            "noise_a": rng.normal(0, 1, 3 * n),
            "noise_b": rng.normal(0, 1, 3 * n),
        },
        dtype=np.float32,
    )
    y = np.zeros(3 * n, dtype=int)
    y[:n] = 1  # dos: rule == 80
    inside = (frame["noise_a"].abs() < 0.8) & (frame["noise_b"].abs() < 0.8) & (y != 1)
    y[inside.to_numpy()] = 2  # brute_force: a box in the two noise features
    classifier = XGBClassifier(
        objective="multi:softprob", num_class=3, tree_method="hist", n_estimators=30, max_depth=4
    )
    return classifier.fit(frame, y), frame, y


def test_feature_gain_per_class_reads_only_the_trees_of_that_class(three_class_model):
    model, _, _ = three_class_model
    booster = model.get_booster()
    dos = feature_gain(booster, 3, 1)
    brute = feature_gain(booster, 3, 2)
    assert dos[0]["feature"] == "rule" and dos[0]["gain_share"] > 0.9 and dos[0]["distinct_thresholds"] == 1
    assert {row["feature"] for row in brute[:2]} == {"noise_a", "noise_b"}
    assert brute[0]["distinct_thresholds"] > 2
    everything = feature_gain(booster)
    assert sum(row["splits"] for row in everything) == sum(
        row["splits"] for index in range(3) for row in feature_gain(booster, 3, index)
    )


def test_shortcut_check_marks_the_class_that_is_a_single_rule(three_class_model):
    model, frame, y = three_class_model
    check = {row["class"]: row for row in shortcut_check(model, frame, y, ["benign", "dos", "brute_force"])}
    assert set(check) == {"dos", "brute_force"}  # benign is not an attack class
    assert check["dos"]["top_feature"] == "rule" and check["dos"]["single_rule"] is True
    assert check["dos"]["alerted"] == 1.0
    assert check["dos"]["alerted_top_feature_shuffled"] < 0.6  # two thirds of the rows carry rule == 20
    assert check["brute_force"]["single_rule"] is False
    assert check["brute_force"]["alerted"] > 0.9
    assert len(check["brute_force"]["top_features"]) == 3


def test_evaluate_xgboost_includes_the_shortcut_check(three_class_model, tmp_path):
    model, frame, y = three_class_model
    model.save_model(tmp_path / "model.ubj")
    (tmp_path / "features.json").write_text(json.dumps(FEATURES))
    (tmp_path / "label_map.json").write_text(json.dumps({"benign": 0, "dos": 1, "brute_force": 2}))
    names = np.array(["benign", "dos", "brute_force"])
    labels = pd.Series(np.array(["Benign", "DoS attacks-Hulk", "SSH-Bruteforce"])[y])
    metrics, lines = evaluate_xgboost(tmp_path, frame, pd.Series(names[y]), labels)
    report = "\n".join(lines)
    assert "## Shortcut check per class" in report
    assert [row["class"] for row in metrics["shortcut_check"]] == ["dos", "brute_force"]
    assert "| dataset label | rows | own class | recall | alerted | share alerted |" in report
    assert all("own_class" in row for row in metrics["by_dataset_label"])


def test_score_csv_with_an_anomaly_model(model, other_day, tmp_path):
    import joblib
    from sklearn.ensemble import IsolationForest

    folder = save_model(model, tmp_path / "xgb-test")
    iso = tmp_path / "iso-test"
    iso.mkdir()
    rng = np.random.default_rng(0)
    train = np.column_stack([rng.normal(20, 1, 300), rng.normal(0, 1, 300), rng.normal(5, 1, 300)])
    forest = IsolationForest(n_estimators=50, random_state=0).fit(train.astype(np.float32))
    threshold = float(np.median(-forest.score_samples(train.astype(np.float32))))
    joblib.dump(forest, iso / "model.joblib")
    (iso / "features.json").write_text(json.dumps(FEATURES))
    (iso / "threshold.json").write_text(json.dumps({"threshold": threshold}))

    table, info = score_csv(folder, other_day, iso)
    assert info["anomaly_model"] is True
    plain, _ = score_csv(folder, other_day)
    frame = pd.read_csv(other_day)
    flagged = -forest.score_samples(frame[FEATURES].to_numpy(dtype=np.float32)) > threshold
    for row, without in zip(table, plain):
        rows = (frame["Label"] == row["dataset_label"]).to_numpy()
        assert row["anomaly"] == int(flagged[rows].sum())
        assert row["alerted"] == without["alerted"]  # the classifier's count is not changed
        assert max(row["alerted"], row["anomaly"]) <= row["either"] <= row["rows"]
    assert all(row["anomaly"] == 0 and row["either"] == 0 for row in plain)

    report = "\n".join(csv_report(folder, other_day, iso))
    assert "flagged by the Isolation Forest" in report and "Isolation Forest: `iso-test`." in report
    with pytest.raises(SystemExit):
        score_csv(iso, other_day, iso)  # the anomaly model goes with a classifier


def test_score_csv_follows_the_thresholds_of_the_model(model, other_day, tmp_path):
    folder = save_model(model, tmp_path / "xgb-test")
    plain, _ = score_csv(folder, other_day)
    # a threshold no probability reaches: the classifier raises no alert at all
    (folder / "thresholds.json").write_text(json.dumps({"thresholds": {"brute_force": 1.0001}}))
    table, info = score_csv(folder, other_day)
    assert info["thresholds"] == {"brute_force": 1.0001}
    for row, without in zip(table, plain):
        assert (row["alerted"], row["right_class"]) == (0, 0)
        assert row["alerted_default"] == without["alerted"]  # the count at 0.5 is still reported
        assert row["right_class_default"] == without["right_class"]
        assert row["predicted"] == without["predicted"]
    report = "\n".join(csv_report(folder, other_day))
    assert "| alerted at 0.5 | share | right class at 0.5 | share |" in report
    assert (
        "| FTP-BruteForce | brute_force | 3 | 0 | 0.0000 | 0 | 0.0000 | 3 | 1.0000 | 3 | 1.0000 | yes |"
        in report
    )
    assert "| Benign | benign | 6 | 0 | 0.0000 | - | - | 1 | 0.1667 | - | - | yes |" in report
    assert "Thresholds of the model: brute_force 1.0001." in report


def test_evaluate_xgboost_reports_the_operating_point(three_class_model, tmp_path):
    model, frame, y = three_class_model
    model.save_model(tmp_path / "model.ubj")
    (tmp_path / "features.json").write_text(json.dumps(FEATURES))
    (tmp_path / "label_map.json").write_text(json.dumps({"benign": 0, "dos": 1, "brute_force": 2}))
    names = np.array(["benign", "dos", "brute_force"])
    labels = pd.Series(np.array(["Benign", "DoS attacks-Hulk", "SSH-Bruteforce"])[y])

    without, lines = evaluate_xgboost(tmp_path, frame, pd.Series(names[y]), labels)
    assert "operating_point" not in without and "## Operating point" not in "\n".join(lines)

    (tmp_path / "thresholds.json").write_text(json.dumps({"thresholds": {"dos": 0.5, "brute_force": 0.99}}))
    metrics, lines = evaluate_xgboost(tmp_path, frame, pd.Series(names[y]), labels)
    report = "\n".join(lines)
    point = metrics["operating_point"]
    assert point["thresholds"] == {"dos": 0.5, "brute_force": 0.99}
    default, chosen = point["default"]["per_class"], point["chosen"]["per_class"]
    assert chosen["dos"] == default["dos"]  # its threshold is the default
    assert chosen["brute_force"]["recall"] < default["brute_force"]["recall"]
    assert point["chosen"]["benign_alerted"] <= point["default"]["benign_alerted"]
    assert metrics["accuracy"] == without["accuracy"]  # the most likely class is not changed
    assert "## Operating point" in report
    assert "| class | threshold | test rows | recall at 0.5 | recall at the threshold |" in report
    assert "| alerted with its own class | share | alerted at 0.5 | share |" in report
    by_label = {row["dataset_label"]: row for row in metrics["by_dataset_label"]}
    assert by_label["SSH-Bruteforce"]["alerted"] < by_label["SSH-Bruteforce"]["alerted_default"]
    assert by_label["SSH-Bruteforce"]["alerted"] == chosen["brute_force"]["alerted"]
