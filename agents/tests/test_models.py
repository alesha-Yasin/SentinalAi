"""The model wrappers with tiny real models saved in the layout that ml/train_*.py writes."""

import json
import os

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest
from sqlalchemy import create_engine, text
from xgboost import XGBClassifier

from agents.threat_detection.detector import Detector
from agents.threat_detection.models import (
    IsolationForestModel,
    XGBoostModel,
    find_model_dir,
    newest_model_dir,
    read_thresholds,
)

FEATURES = ["Dst Port", "Protocol", "Flow Duration", "Tot Fwd Pkts", "Fwd Pkt Len Max", "Flow Byts/s"]
CLASSES = ["benign", "dos", "web_attack"]
CENTRES = {
    "benign": [443, 6, 2e6, 12, 400, 5e3],
    "dos": [80, 6, 5e4, 3, 120, 9e5],
    "web_attack": [8080, 6, 5e6, 30, 1400, 2e4],
}


def rows(name: str, n: int, seed: int) -> np.ndarray:
    centre = np.array(CENTRES[name], dtype=np.float64)
    noise = np.random.default_rng(seed).normal(0, 0.05, size=(n, len(FEATURES)))
    return (centre * (1 + noise)).astype(np.float32)


@pytest.fixture(scope="module")
def models_dir(tmp_path_factory):
    root = tmp_path_factory.mktemp("models")
    x = np.vstack([rows(name, 200, seed) for seed, name in enumerate(CLASSES)])
    y = np.repeat(np.arange(len(CLASSES)), 200)

    xgb_dir = root / "xgb-folder"
    xgb_dir.mkdir()
    classifier = XGBClassifier(
        objective="multi:softprob", tree_method="hist", n_estimators=20, max_depth=3, learning_rate=0.3
    )
    classifier.fit(pd.DataFrame(x, columns=FEATURES), y)
    classifier.save_model(xgb_dir / "model.ubj")
    (xgb_dir / "features.json").write_text(json.dumps(FEATURES))
    (xgb_dir / "label_map.json").write_text(json.dumps({name: i for i, name in enumerate(CLASSES)}))
    (xgb_dir / "metrics.json").write_text(json.dumps({"model_type": "xgboost", "version": "xgb-test.1"}))

    iso_dir = root / "iso-test.1"
    iso_dir.mkdir()
    forest = IsolationForest(n_estimators=50, contamination=0.01, random_state=0, n_jobs=-1)
    forest.fit(rows("benign", 400, seed=7))
    joblib.dump(forest, iso_dir / "model.joblib")
    benign_scores = -forest.score_samples(rows("benign", 400, seed=8))
    (iso_dir / "features.json").write_text(json.dumps(FEATURES))
    (iso_dir / "threshold.json").write_text(
        json.dumps({"threshold": float(np.quantile(benign_scores, 0.99))})
    )
    return root


@pytest.fixture(scope="module")
def xgb(models_dir):
    return XGBoostModel(models_dir / "xgb-folder")


@pytest.fixture(scope="module")
def iso(models_dir):
    return IsolationForestModel(models_dir / "iso-test.1")


def test_xgboost_model_reads_the_artefacts(xgb):
    assert xgb.version == "xgb-test.1"  # from metrics.json, not the folder name
    assert xgb.feature_names == FEATURES
    assert xgb.classes == CLASSES


def test_xgboost_model_predicts_class_probabilities(xgb):
    for index, name in enumerate(CLASSES):
        proba = xgb.predict_proba(rows(name, 1, seed=50 + index))
        assert proba.shape == (len(CLASSES),)
        assert proba.sum() == pytest.approx(1.0, abs=1e-4)
        assert int(np.argmax(proba)) == index


def test_top_features_are_the_five_largest_shap_contributions(xgb):
    x = rows("dos", 1, seed=60)
    top = xgb.top_features(x, class_index=1)
    assert len(top) == 5
    assert all(set(item) == {"name", "value", "contribution"} for item in top)
    contributions = [item["contribution"] for item in top]
    assert contributions == sorted(contributions, reverse=True)
    assert contributions[0] > 0
    for item in top:
        assert item["value"] == pytest.approx(float(x[0, FEATURES.index(item["name"])]))


def test_shap_explainer_and_builtin_treeshap_agree(models_dir):
    x = rows("web_attack", 1, seed=61)
    with_shap = XGBoostModel(models_dir / "xgb-folder")
    builtin = XGBoostModel(models_dir / "xgb-folder")
    builtin._use_builtin_shap(RuntimeError("forced for the test"))
    for class_index in range(len(CLASSES)):
        np.testing.assert_allclose(
            with_shap._shap_values(x, class_index), builtin._shap_values(x, class_index), atol=1e-4
        )
    assert with_shap._explainer is not None  # the TreeExplainer path was used, not the fallback
    assert with_shap.top_features(x, 2)[0]["name"] == builtin.top_features(x, 2)[0]["name"]


def test_isolation_forest_model_scores_outliers_higher(iso):
    assert iso.version == "iso-test.1"  # no metrics.json: the folder name
    assert iso.model.n_jobs == 1
    typical = iso.anomaly_score(rows("benign", 1, seed=70))
    outlier = iso.anomaly_score(np.array([[1, 17, 9e9, 90000, 65000, 9e9]], dtype=np.float32))
    assert 0 < typical < outlier <= 1
    assert typical < iso.threshold < outlier


def test_isolation_forest_top_features(iso):
    x = np.array([[443, 6, 9e9, 12, 400, 5e3]], dtype=np.float32)  # only Flow Duration is unusual
    top = iso.top_features(x)
    assert len(top) == 5
    assert top[0]["name"] == "Flow Duration"
    assert top[0]["contribution"] > 0  # positive = pushes towards anomalous


def test_detector_with_real_models(xgb, iso):
    detector = Detector(xgb, iso)
    features = dict(zip(FEATURES, rows("dos", 1, seed=80)[0].tolist()))
    alert = detector.score({"flow_id": "f-1", "sensor_id": "sensor-01", "features": features})[0]
    assert (alert["source"], alert["attack_type"], alert["model_version"]) == ("xgboost", "dos", "xgb-test.1")
    assert 0.5 <= alert["model_confidence"] <= 1
    assert len(alert["top_features"]) == 5
    json.dumps(alert)  # only plain JSON types

    assert alert["top_features"][0]["value"] == features[alert["top_features"][0]["name"]]

    benign = dict(zip(FEATURES, rows("benign", 1, seed=81)[0].tolist()))
    assert detector.score({"flow_id": "f-2", "features": benign}) == []

    odd = {**benign, "Flow Duration": 9e9, "Tot Fwd Pkts": 90000, "Flow Byts/s": 9e9}
    alerts = Detector(None, iso).score({"flow_id": "f-3", "features": odd})
    assert [(a["source"], a["attack_type"]) for a in alerts] == [("isolation_forest", "anomaly")]
    assert 0 < alerts[0]["model_confidence"] <= 0.69  # anomaly alerts are capped


def test_newest_model_dir_picks_the_latest_folder_of_the_type(models_dir, tmp_path):
    assert newest_model_dir(tmp_path, "xgboost") is None
    assert newest_model_dir(tmp_path / "missing", "xgboost") is None
    assert newest_model_dir(models_dir, "isolation_forest") == models_dir / "iso-test.1"
    for name, mtime in (("xgb-old", 1_000_000), ("xgb-new", 2_000_000)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "model.ubj").write_bytes(b"model")
        os.utime(tmp_path / name / "model.ubj", (mtime, mtime))
    (tmp_path / "not-a-model").mkdir()
    assert newest_model_dir(tmp_path, "xgboost") == tmp_path / "xgb-new"


def registry(rows_to_insert: list[tuple]) -> object:
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE model_versions (model_id INTEGER PRIMARY KEY, model_type TEXT, version TEXT, "
                "file_path TEXT, is_active BOOLEAN, trained_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)"
            )
        )
        for model_type, version, file_path, is_active in rows_to_insert:
            conn.execute(
                text(
                    "INSERT INTO model_versions (model_type, version, file_path, is_active) "
                    "VALUES (:model_type, :version, :file_path, :is_active)"
                ),
                {
                    "model_type": model_type,
                    "version": version,
                    "file_path": file_path,
                    "is_active": is_active,
                },
            )
    return engine


def test_active_model_of_the_registry_is_used(models_dir, tmp_path):
    for name in ("xgb-a", "xgb-b"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "model.ubj").write_bytes(b"model")
    os.utime(tmp_path / "xgb-b" / "model.ubj", (2_000_000_000, 2_000_000_000))  # the newest folder
    engine = registry(
        [
            ("xgboost", "xgb-a", str(tmp_path / "xgb-a"), True),
            ("xgboost", "xgb-b", str(tmp_path / "xgb-b"), False),
            ("isolation_forest", "iso-x", "ml/models/iso-test.1", True),
        ]
    )
    assert find_model_dir(engine, tmp_path, "xgboost") == tmp_path / "xgb-a"
    # a relative path that is not in the repository is looked up by folder name in the models folder
    assert find_model_dir(engine, models_dir, "isolation_forest") == models_dir / "iso-test.1"


def test_falls_back_to_the_newest_folder(models_dir):
    no_table = create_engine("sqlite://")
    assert find_model_dir(no_table, models_dir, "xgboost") == models_dir / "xgb-folder"
    nothing_active = registry([("xgboost", "xgb-a", "/nowhere/xgb-a", False)])
    assert find_model_dir(nothing_active, models_dir, "xgboost") == models_dir / "xgb-folder"
    missing_on_disk = registry([("xgboost", "xgb-a", "/nowhere/xgb-a", True)])
    assert find_model_dir(missing_on_disk, models_dir, "xgboost") == models_dir / "xgb-folder"


def copy_of_the_model(models_dir, tmp_path, thresholds_file: str | None):
    """The XGBoost folder of the fixture, with the given text as thresholds.json."""
    folder = tmp_path / "xgb-with-thresholds"
    folder.mkdir()
    for name in ("model.ubj", "features.json", "label_map.json", "metrics.json"):
        (folder / name).write_bytes((models_dir / "xgb-folder" / name).read_bytes())
    if thresholds_file is not None:
        (folder / "thresholds.json").write_text(thresholds_file)
    return folder


def test_a_model_without_thresholds_file_alerts_at_the_default(xgb, models_dir):
    assert not (models_dir / "xgb-folder" / "thresholds.json").exists()
    assert xgb.thresholds == {}
    assert read_thresholds(models_dir / "xgb-folder", CLASSES) == {}


def test_thresholds_file_is_read_and_applied(models_dir, tmp_path):
    written = {"thresholds": {"dos": 1.0001, "web_attack": 0.5}, "default": 0.5, "benign_alert_budget": 0.005}
    model = XGBoostModel(copy_of_the_model(models_dir, tmp_path, json.dumps(written)))
    assert model.thresholds == {"dos": 1.0001, "web_attack": 0.5}

    detector = Detector(model, None)
    dos = {"flow_id": "f-1", "features": dict(zip(FEATURES, rows("dos", 1, seed=80)[0].tolist()))}
    web = {"flow_id": "f-2", "features": dict(zip(FEATURES, rows("web_attack", 1, seed=82)[0].tolist()))}
    assert detector.score(dos) == []  # no probability reaches 1.0001: dos never alerts
    assert [a["attack_type"] for a in detector.score(web)] == ["web_attack"]
    # the same flow with the model that has no thresholds file
    plain = Detector(XGBoostModel(models_dir / "xgb-folder"), None)
    assert [a["attack_type"] for a in plain.score(dos)] == ["dos"]


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("not json", {}),
        ("[]", {}),
        (json.dumps({"dos": 0.9}), {}),  # no `thresholds` object
        (json.dumps({"thresholds": [0.9]}), {}),
        (json.dumps({"thresholds": {"dos": "high", "web_attack": 0.8}}), {"web_attack": 0.8}),
        (json.dumps({"thresholds": {"dos": 0, "web_attack": True, "botnet": 0.9}}), {}),
        (json.dumps({"thresholds": {"dos": 1}}), {"dos": 1.0}),
    ],
)
def test_unusable_thresholds_fall_back_to_the_default(models_dir, tmp_path, content, expected):
    folder = copy_of_the_model(models_dir, tmp_path, content)
    assert read_thresholds(folder, CLASSES) == expected
    assert XGBoostModel(folder).thresholds == expected
