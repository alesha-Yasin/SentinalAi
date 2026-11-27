"""Detection models: find the active model folders and wrap the artefacts written by ml/train_*.py."""

import json
import logging
from pathlib import Path

import numpy as np
from sqlalchemy import text

log = logging.getLogger("threat_detection")

XGBOOST = "xgboost"
ISOLATION_FOREST = "isolation_forest"
MODEL_FILES = {XGBOOST: "model.ubj", ISOLATION_FOREST: "model.joblib"}
THRESHOLDS_FILE = "thresholds.json"
TOP_FEATURES = 5
REPO_ROOT = Path(__file__).resolve().parents[3]


def default_models_dir() -> Path:
    return REPO_ROOT / "ml" / "models"


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _version_of(model_dir: Path) -> str:
    metrics = model_dir / "metrics.json"
    if metrics.exists():
        version = _read_json(metrics).get("version")
        if version:
            return str(version)
    return model_dir.name


def read_thresholds(model_dir: Path, classes: list[str]) -> dict[str, float]:
    """Alert probability per class from thresholds.json, written by ml/train_xgboost.py.

    {} when the model has no such file; the detector then uses its default for every class. An
    entry that is not a positive number, or names a class the model does not have, is ignored
    with a warning, and so is a file that cannot be read.
    """
    path = model_dir / THRESHOLDS_FILE
    if not path.exists():
        return {}
    try:
        entries = _read_json(path)["thresholds"].items()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        log.warning("%s cannot be read (%s): default alert probability for every class", path, e)
        return {}
    thresholds = {}
    for name, value in entries:
        usable = isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0
        if name not in classes or not usable:
            log.warning("%s: entry %r: %r ignored", path, name, value)
            continue
        thresholds[name] = float(value)
    return thresholds


def top_contributions(names: list[str], values: np.ndarray, contributions: np.ndarray) -> list[dict]:
    """The TOP_FEATURES largest contributions as [{name, value, contribution}], largest first."""
    order = np.argsort(-np.asarray(contributions, dtype=np.float64), kind="stable")[:TOP_FEATURES]
    return [
        {"name": names[i], "value": float(values[i]), "contribution": round(float(contributions[i]), 6)}
        for i in order
    ]


class XGBoostModel:
    """model.ubj + features.json + label_map.json (+ thresholds.json) of one model version."""

    model_type = XGBOOST

    def __init__(self, model_dir: Path):
        import xgboost

        self._xgboost = xgboost
        self.version = _version_of(model_dir)
        self.feature_names: list[str] = list(_read_json(model_dir / "features.json"))
        label_map = _read_json(model_dir / "label_map.json")
        self.classes: list[str] = [name for name, _ in sorted(label_map.items(), key=lambda item: item[1])]
        # alert probability per class; a class that is not listed uses the default of the detector
        self.thresholds: dict[str, float] = read_thresholds(model_dir, self.classes)
        self.booster = xgboost.Booster()
        self.booster.load_model(str(model_dir / "model.ubj"))
        self._explainer = None
        self._builtin_shap = False

    def predict_proba(self, x: np.ndarray) -> np.ndarray:
        """Class probabilities of one flow, in the order of `classes`."""
        return np.asarray(self.booster.inplace_predict(x))[0]

    def warm_up(self) -> None:
        """Run one prediction and one explanation so the first alert is not delayed by start-up work."""
        zeros = np.zeros((1, len(self.feature_names)), dtype=np.float32)
        self.predict_proba(zeros)
        self.top_features(zeros, 0)

    def top_features(self, x: np.ndarray, class_index: int) -> list[dict]:
        """The largest SHAP contributions towards `classes[class_index]` for one flow."""
        return top_contributions(self.feature_names, x[0], self._shap_values(x, class_index))

    def _shap_values(self, x: np.ndarray, class_index: int) -> np.ndarray:
        if self._explainer is None and not self._builtin_shap:
            try:
                import shap

                self._explainer = shap.TreeExplainer(self.booster)
            except Exception as e:
                self._use_builtin_shap(e)
        if self._explainer is not None:
            try:
                return _class_slice(self._explainer.shap_values(x), class_index)
            except Exception as e:
                self._use_builtin_shap(e)
        # XGBoost's own TreeSHAP: (rows, classes, features + bias)
        matrix = self._xgboost.DMatrix(x, feature_names=self.feature_names)
        return np.asarray(self.booster.predict(matrix, pred_contribs=True))[0, class_index, :-1]

    def _use_builtin_shap(self, error: Exception) -> None:
        log.warning("shap TreeExplainer not usable (%s); using the TreeSHAP built into XGBoost", error)
        self._explainer, self._builtin_shap = None, True


def _class_slice(values, class_index: int) -> np.ndarray:
    """SHAP values of one row for one class; shap returns a list per class or (rows, features, classes)."""
    if isinstance(values, list):
        return np.asarray(values[class_index])[0]
    values = np.asarray(values)
    return values[0, :, class_index] if values.ndim == 3 else values[0]


class IsolationForestModel:
    """model.joblib + threshold.json + features.json of one model version."""

    model_type = ISOLATION_FOREST

    def __init__(self, model_dir: Path):
        import joblib

        self.version = _version_of(model_dir)
        self.feature_names: list[str] = list(_read_json(model_dir / "features.json"))
        self.threshold = float(_read_json(model_dir / "threshold.json")["threshold"])
        self.model = joblib.load(model_dir / "model.joblib")
        self.model.n_jobs = 1  # one flow at a time: worker start-up would cost more than it saves
        self._explainer = None
        self._shap_failed = False

    def anomaly_score(self, x: np.ndarray) -> float:
        """Normalised anomaly score of one flow: 0..1, higher is more anomalous."""
        return float(-self.model.score_samples(x)[0])

    def warm_up(self) -> None:
        zeros = np.zeros((1, len(self.feature_names)), dtype=np.float32)
        self.anomaly_score(zeros)
        self.top_features(zeros)

    def top_features(self, x: np.ndarray) -> list[dict]:
        """The features that push the flow towards `anomalous` the most (SHAP), [] when unavailable."""
        if self._shap_failed:
            return []
        try:
            if self._explainer is None:
                import shap

                self._explainer = shap.TreeExplainer(self.model)
            values = np.asarray(self._explainer.shap_values(x))[0]
        except Exception as e:
            log.warning("no SHAP explanation for isolation forest alerts (%s)", e)
            self._shap_failed = True
            return []
        # shap explains the sklearn score, where lower is more anomalous: flip the sign
        return top_contributions(self.feature_names, x[0], -values)


def newest_model_dir(models_dir: Path, model_type: str) -> Path | None:
    """The most recently written model folder of this type under `models_dir`."""
    marker = MODEL_FILES[model_type]
    if not models_dir.is_dir():
        return None
    folders = [d for d in models_dir.iterdir() if d.is_dir() and (d / marker).exists()]
    return max(folders, key=lambda d: (d / marker).stat().st_mtime, default=None)


def active_model_dir(engine, models_dir: Path, model_type: str) -> Path | None:
    """Folder of the model that model_versions marks active for this type, if it is on disk."""
    with engine.connect() as conn:
        row = conn.execute(
            text(
                "SELECT version, file_path FROM model_versions "
                "WHERE model_type = :model_type AND is_active "
                "ORDER BY trained_at DESC, model_id DESC LIMIT 1"
            ),
            {"model_type": model_type},
        ).first()
    if row is None:
        return None
    stored = Path(row.file_path)
    candidates = [stored] if stored.is_absolute() else [REPO_ROOT / stored, models_dir / stored.name]
    for folder in candidates:
        if (folder / MODEL_FILES[model_type]).exists():
            return folder
    log.warning("active %s model %s is registered but %s is not on disk", model_type, row.version, stored)
    return None


def find_model_dir(engine, models_dir: Path, model_type: str) -> Path | None:
    """Active model from model_versions; fallback: the newest folder in ml/models/."""
    try:
        folder = active_model_dir(engine, models_dir, model_type)
        if folder is not None:
            return folder
        log.warning("no active %s model in model_versions, using the newest folder", model_type)
    except Exception as e:
        log.warning(
            "cannot read model_versions (%s), using the newest %s folder", type(e).__name__, model_type
        )
    return newest_model_dir(models_dir, model_type)


def load_models(engine, models_dir: Path) -> tuple[XGBoostModel | None, IsolationForestModel | None]:
    loaded = {}
    for model_type, wrapper in ((XGBOOST, XGBoostModel), (ISOLATION_FOREST, IsolationForestModel)):
        folder = find_model_dir(engine, models_dir, model_type)
        if folder is None:
            log.error("no %s model found in %s - train one with ml/train_*.py", model_type, models_dir)
            loaded[model_type] = None
            continue
        loaded[model_type] = wrapper(folder)
        loaded[model_type].warm_up()
        log.info("loaded %s model %s from %s", model_type, loaded[model_type].version, folder)
        if model_type == XGBOOST:
            thresholds = loaded[model_type].thresholds
            listed = ", ".join(f"{name} {value:.4f}" for name, value in thresholds.items())
            log.info("alert thresholds: %s", listed or f"no {THRESHOLDS_FILE}, default for every class")
    return loaded[XGBOOST], loaded[ISOLATION_FOREST]
