import json

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.db.models import ModelVersion
from app.db.session import Base
from mlcommon import REPO_ROOT
from registry import register, stored_path


@pytest.fixture()
def session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        yield db
    engine.dispose()


def make_model(tmp_path, version: str, model_type: str = "xgboost"):
    folder = tmp_path / version
    folder.mkdir()
    (folder / ("model.ubj" if model_type == "xgboost" else "model.joblib")).write_bytes(b"model")
    metrics = {
        "model_type": model_type,
        "version": version,
        "macro_f1": 0.9,
        "trained_at": "2026-11-01T10:00:00Z",
    }
    (folder / "metrics.json").write_text(json.dumps(metrics), encoding="utf-8")
    return folder


def active(session, model_type: str) -> list[str]:
    rows = session.scalars(
        select(ModelVersion).where(ModelVersion.model_type == model_type, ModelVersion.is_active)
    )
    return [row.version for row in rows]


def test_register_inserts_an_inactive_row(session, tmp_path):
    row = register(session, make_model(tmp_path, "xgb-2026.11.1"))
    assert (row.model_type, row.version, row.is_active) == ("xgboost", "xgb-2026.11.1", False)
    assert row.metrics["macro_f1"] == 0.9
    assert row.file_path == str((tmp_path / "xgb-2026.11.1").resolve())


def test_activate_deactivates_the_previous_model_of_the_same_type(session, tmp_path):
    register(session, make_model(tmp_path, "xgb-2026.11.1"), activate=True)
    register(session, make_model(tmp_path, "iso-2026.11.1", "isolation_forest"), activate=True)
    register(session, make_model(tmp_path, "xgb-2026.11.2"), activate=True)
    assert active(session, "xgboost") == ["xgb-2026.11.2"]
    assert active(session, "isolation_forest") == ["iso-2026.11.1"]


def test_registering_again_updates_the_row(session, tmp_path):
    folder = make_model(tmp_path, "xgb-2026.11.1")
    register(session, folder, activate=True)
    (folder / "metrics.json").write_text(
        json.dumps({"version": "xgb-2026.11.1", "macro_f1": 0.5}), encoding="utf-8"
    )
    row = register(session, folder)
    assert session.scalars(select(ModelVersion.model_id)).all() == [row.model_id]
    assert row.metrics["macro_f1"] == 0.5
    assert row.is_active  # registering without --activate does not deactivate


def test_version_falls_back_to_the_folder_name(session, tmp_path):
    folder = make_model(tmp_path, "iso-2026.11.1", "isolation_forest")
    (folder / "metrics.json").unlink()
    row = register(session, folder)
    assert (row.model_type, row.version, row.metrics) == ("isolation_forest", "iso-2026.11.1", None)


def test_paths_inside_the_repository_are_stored_relative():
    assert stored_path(REPO_ROOT / "ml" / "models" / "xgb-2026.11.1") == "ml/models/xgb-2026.11.1"
