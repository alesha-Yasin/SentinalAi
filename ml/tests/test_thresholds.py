"""The alert threshold per class: how it is chosen on a validation split and how it is applied."""

import json

import numpy as np
import pandas as pd
import pytest

from mlcommon import (
    ALERT_PROBABILITY,
    alerted_rows,
    choose_thresholds,
    operating_point,
    read_thresholds,
)
from train_xgboost import PARAMS, train, validation_split

CLASSES = ["benign", "dos", "web_attack"]


def rows(true_class: int, predicted: int, probabilities: list[float]) -> tuple[np.ndarray, np.ndarray]:
    """Rows of one true class that are all taken for `predicted` with the given probabilities."""
    proba = np.zeros((len(probabilities), len(CLASSES)))
    for i, p in enumerate(probabilities):
        proba[i] = (1 - p) / (len(CLASSES) - 1)
        proba[i, predicted] = p
    return proba, np.full(len(probabilities), true_class)


def stack(*parts):
    return np.vstack([p for p, _ in parts]), np.concatenate([y for _, y in parts])


def test_alerted_rows_uses_the_threshold_of_the_predicted_class():
    proba, _ = stack(rows(0, 0, [0.9]), rows(1, 1, [0.6, 0.8]), rows(2, 2, [0.6, 0.45]))
    assert alerted_rows(proba, CLASSES).tolist() == [False, True, True, True, False]
    assert alerted_rows(proba, CLASSES, {}).tolist() == [False, True, True, True, False]
    # only dos has a threshold: web_attack stays at the default
    assert alerted_rows(proba, CLASSES, {"dos": 0.7}).tolist() == [False, False, True, True, False]
    assert alerted_rows(proba, CLASSES, {"dos": 0.8, "web_attack": 0.61}).tolist() == [False] * 2 + [
        True,
        False,
        False,
    ]
    assert ALERT_PROBABILITY == 0.5


def test_thresholds_stay_at_the_default_when_the_benign_alerts_are_within_the_budget():
    # 1000 benign rows, 4 of them alert: 0.4% is within 0.5%
    proba, y = stack(
        rows(0, 0, [0.99] * 996), rows(0, 1, [0.7] * 4), rows(1, 1, [0.9] * 50), rows(2, 2, [0.8] * 50)
    )
    assert choose_thresholds(proba, y, CLASSES) == {"dos": 0.5, "web_attack": 0.5}


def test_threshold_is_put_just_above_the_benign_alerts_that_must_go():
    # 1000 benign rows, 8 alert as dos: at most 5 may stay, so the three weakest must go
    benign_dos = [0.55, 0.60, 0.65, 0.91, 0.92, 0.93, 0.94, 0.95]
    proba, y = stack(
        rows(0, 0, [0.99] * 992),
        rows(0, 1, benign_dos),
        rows(1, 1, [0.58, 0.62, 0.70, 0.80, 0.99]),
        rows(2, 2, [0.9] * 20),
    )
    thresholds = choose_thresholds(proba, y, CLASSES)
    assert thresholds == {"dos": 0.6501, "web_attack": 0.5}
    point = operating_point(proba, y, CLASSES, thresholds)
    assert (point["benign_rows"], point["benign_alerted"]) == (1000, 5)
    assert point["benign_alert_rate"] == 0.005
    assert point["per_class"]["dos"] == {
        "rows": 5,
        "alerted": 3,
        "share_alerted": 0.6,
        "right_class": 3,
        "recall": 0.6,
    }
    assert operating_point(proba, y, CLASSES)["benign_alerted"] == 8  # at the default


def test_the_class_that_loses_the_least_gives_up_its_benign_alerts():
    # 1200 benign rows, 6 alert as dos and 6 as web_attack: 6 of the 12 must go.
    # Silencing dos up to 0.90 costs no dos row; any higher threshold for web_attack costs all of
    # its rows, which sit at 0.60.
    proba, y = stack(
        rows(0, 0, [0.99] * 1188),
        rows(0, 1, [0.61, 0.62, 0.63, 0.64, 0.65, 0.66]),
        rows(0, 2, [0.61, 0.62, 0.63, 0.64, 0.65, 0.66]),
        rows(1, 1, [0.95] * 40),
        rows(2, 2, [0.60] * 40),
    )
    thresholds = choose_thresholds(proba, y, CLASSES)
    # all six benign rows taken for dos are silenced, web_attack is left alone
    assert thresholds == {"dos": 0.6601, "web_attack": 0.5}
    point = operating_point(proba, y, CLASSES, thresholds)
    assert point["benign_alerted"] == 6
    assert point["per_class"]["dos"]["recall"] == 1.0
    assert point["per_class"]["web_attack"]["recall"] == 1.0


def test_every_class_weighs_the_same_whatever_its_number_of_rows():
    # 2000 benign rows, 11 alert as dos and 11 as web_attack; 10 may stay. Clearing dos costs 30 of
    # its 3000 rows (1%), clearing web_attack 3 of its 10 rows (30%): dos gives way, although that
    # silences ten times as many rows.
    proba, y = stack(
        rows(0, 0, [0.99] * 1978),
        rows(0, 1, [0.70] * 11),
        rows(0, 2, [0.70] * 11),
        rows(1, 1, [0.65] * 30 + [0.95] * 2970),
        rows(2, 2, [0.65] * 3 + [0.95] * 7),
    )
    thresholds = choose_thresholds(proba, y, CLASSES)
    point = operating_point(proba, y, CLASSES, thresholds)
    assert point["benign_alerted"] <= 10
    assert thresholds["dos"] == 0.7001
    assert point["per_class"]["dos"]["recall"] == 0.99
    # one of the eleven benign rows taken for web_attack would be enough, but they all sit at 0.70
    assert thresholds["web_attack"] == 0.5 or point["per_class"]["web_attack"]["recall"] == 0.7


def test_a_benign_row_with_probability_one_switches_the_class_off():
    proba, y = stack(rows(0, 0, [0.99] * 10), rows(0, 1, [1.0]), rows(1, 1, [0.9, 1.0]), rows(2, 2, [0.9]))
    thresholds = choose_thresholds(proba, y, CLASSES)  # 11 benign rows: none may alert
    assert thresholds["dos"] > 1.0
    assert not alerted_rows(proba, CLASSES, thresholds)[y == 1].any()
    assert operating_point(proba, y, CLASSES, thresholds)["benign_alerted"] == 0


def test_chosen_thresholds_never_exceed_the_budget_on_random_scores():
    rng = np.random.default_rng(3)
    for budget in (0.001, 0.005, 0.02):
        raw = rng.dirichlet([0.4, 0.3, 0.3], size=6000)
        y = rng.choice(3, size=6000, p=[0.7, 0.2, 0.1])
        raw[np.arange(6000), y] += rng.uniform(0, 1.5, 6000)  # the true class is the likelier one
        proba = raw / raw.sum(axis=1, keepdims=True)
        thresholds = choose_thresholds(proba, y, CLASSES, budget)
        assert all(value >= ALERT_PROBABILITY for value in thresholds.values())
        point = operating_point(proba, y, CLASSES, thresholds)
        assert point["benign_alert_rate"] <= budget
        default = operating_point(proba, y, CLASSES)
        assert default["benign_alert_rate"] > budget  # the default was over the budget
        for name in ("dos", "web_attack"):
            assert point["per_class"][name]["recall"] <= default["per_class"][name]["recall"]


def test_read_thresholds_of_a_model_folder(tmp_path):
    assert read_thresholds(tmp_path) == {}  # a model trained before the thresholds: the default
    (tmp_path / "thresholds.json").write_text(json.dumps({"thresholds": {"dos": 0.8, "ddos": 1}}))
    assert read_thresholds(tmp_path) == {"dos": 0.8, "ddos": 1.0}


def test_validation_split_is_stratified_by_dataset_label():
    strata = np.array(["Benign"] * 800 + ["FTP-BruteForce"] * 160 + ["SQL Injection"] * 40 + ["Only one"])
    fit, validation = validation_split(strata, 0.125)
    assert len(fit) + len(validation) == len(strata) and not set(fit) & set(validation)
    counts = pd.Series(strata[validation]).value_counts().to_dict()
    assert counts == {"Benign": 100, "FTP-BruteForce": 20, "SQL Injection": 5}
    assert 1000 in fit  # a label with a single row is used for fitting
    again_fit, again_validation = validation_split(strata, 0.125)
    assert fit.tolist() == again_fit.tolist() and validation.tolist() == again_validation.tolist()


@pytest.fixture()
def toy(monkeypatch):
    """Benign and dos overlap in one feature, so some benign rows alert at the default."""
    monkeypatch.setitem(PARAMS, "n_estimators", 30)
    monkeypatch.setitem(PARAMS, "max_depth", 3)
    rng = np.random.default_rng(11)

    def part(n):
        y = np.repeat([0, 1], n)
        frame = pd.DataFrame(
            {"signal": rng.normal(np.where(y == 1, 2.0, 0.0), 1.0), "noise": rng.normal(0, 1, 2 * n)},
            dtype=np.float32,
        )
        return frame, y, np.where(y == 1, "DoS attacks-Hulk", "Benign")

    return part(4000), part(2000)


def test_train_holds_out_validation_rows_and_keeps_the_benign_alerts_within_the_budget(toy):
    (x_train, y_train, labels), (x_test, y_test, _) = toy
    result = train(x_train, y_train, labels, x_test, y_test, ["benign", "dos"], 0.125)
    assert len(result["validation_rows"]) == 1000 and len(result["fit_rows"]) == 7000
    assert not set(result["fit_rows"]) & set(result["validation_rows"])
    point = result["metrics"]["operating_point"]
    assert point["validation_rows"] == 1000 and point["validation_benign_rows"] == 500
    assert point["thresholds"] == result["thresholds"] and result["thresholds"]["dos"] > 0.5
    assert point["validation"]["default"]["benign_alert_rate"] > 0.005
    assert point["validation"]["chosen"]["benign_alert_rate"] <= 0.005
    # fewer benign test rows alert at the chosen threshold, at the price of recall
    test = point["test"]
    assert test["chosen"]["benign_alert_rate"] < test["default"]["benign_alert_rate"]
    assert test["chosen"]["per_class"]["dos"]["recall"] < test["default"]["per_class"]["dos"]["recall"]
    assert result["metrics"]["benign_alert_rate"] == test["default"]["benign_alert_rate"]


def test_train_without_validation_fits_on_every_row_and_chooses_nothing(toy):
    (x_train, y_train, labels), (x_test, y_test, _) = toy
    result = train(x_train, y_train, labels, x_test, y_test, ["benign", "dos"], 0)
    assert len(result["fit_rows"]) == 8000 and len(result["validation_rows"]) == 0
    assert result["thresholds"] == {} and "operating_point" not in result["metrics"]
