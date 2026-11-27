"""Register a trained model in model_versions and optionally activate it.

usage: python ml/registry.py register --model ml/models/xgb-2026.11.1 --activate

Inserts or updates the row for (model_type, version). With --activate the model becomes the
active one of its type and the previously active model of that type is deactivated.
"""

import argparse
import sys
from datetime import datetime
from pathlib import Path

from mlcommon import REPO_ROOT, model_type_of, read_json, text_table

VERSION_MAX_LENGTH = 20  # model_versions.version


def stored_path(model_dir: Path) -> str:
    """Path saved in model_versions.file_path: relative to the repository when the folder is inside it."""
    resolved = model_dir.resolve()
    try:
        return resolved.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(resolved)


def register(session, model_dir: Path, activate: bool = False):
    """Insert or update the model_versions row of the model in `model_dir`; return the row."""
    from sqlalchemy import select, update

    from app.db.models import ModelVersion

    model_type = model_type_of(model_dir)
    metrics_file = model_dir / "metrics.json"
    metrics = read_json(metrics_file) if metrics_file.exists() else None
    version = str((metrics or {}).get("version") or model_dir.name)
    if len(version) > VERSION_MAX_LENGTH:
        raise SystemExit(f"version '{version}' is longer than {VERSION_MAX_LENGTH} characters")

    row = session.scalar(
        select(ModelVersion).where(ModelVersion.model_type == model_type, ModelVersion.version == version)
    )
    if row is None:
        row = ModelVersion(model_type=model_type, version=version, is_active=False)
        session.add(row)
    row.file_path = stored_path(model_dir)
    row.metrics = metrics
    if metrics and metrics.get("trained_at"):
        row.trained_at = datetime.fromisoformat(metrics["trained_at"].replace("Z", "+00:00"))
    if activate:
        session.execute(
            update(ModelVersion)
            .where(ModelVersion.model_type == model_type, ModelVersion.version != version)
            .values(is_active=False)
        )
        row.is_active = True
    session.commit()
    return row


def open_session():
    """Session on the project database; creates the tables when the database is still empty."""
    sys.path.insert(0, str(REPO_ROOT / "backend"))
    from sqlalchemy import inspect
    from sqlalchemy.exc import OperationalError

    from app.db import models  # noqa: F401  (registers the tables)
    from app.db.session import Base, SessionLocal, engine

    try:
        if not inspect(engine).has_table("model_versions"):
            Base.metadata.create_all(engine)
            print("database tables were missing: created them from backend/app/db/models.py")
    except OperationalError as e:
        target = engine.url.render_as_string(hide_password=True)
        raise SystemExit(
            f"cannot reach the database at {target}\n"
            f"start it with: docker compose up -d postgres redis\n({e.orig})"
        ) from None
    return SessionLocal()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = p.add_subparsers(dest="command", required=True)
    reg = commands.add_parser("register", help="insert or update a model in model_versions")
    reg.add_argument("--model", required=True, help="model folder, e.g. ml/models/xgb-2026.11.1")
    reg.add_argument("--activate", action="store_true", help="make it the active model of its type")
    args = p.parse_args()

    model_dir = Path(args.model)
    if not model_dir.is_dir():
        raise SystemExit(f"{model_dir} is not a folder")

    from sqlalchemy import select

    with open_session() as session:
        from app.db.models import ModelVersion

        row = register(session, model_dir, activate=args.activate)
        print(f"registered {row.model_type} {row.version} (active: {row.is_active})\n")
        rows = session.scalars(
            select(ModelVersion)
            .where(ModelVersion.model_type == row.model_type)
            .order_by(ModelVersion.trained_at.desc())
        ).all()
        print(
            text_table(
                ["model_id", "model_type", "version", "active", "file_path"],
                [
                    [r.model_id, r.model_type, r.version, "yes" if r.is_active else "no", r.file_path]
                    for r in rows
                ],
            )
        )


if __name__ == "__main__":
    main()
