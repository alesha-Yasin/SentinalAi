#!/usr/bin/env bash
set -euo pipefail
cp -n .env.example .env || true
docker compose up -d postgres redis
python -m venv .venv && . .venv/bin/activate
pip install -e "backend[dev]" -e agents
(cd backend && alembic revision --autogenerate -m "initial tables" && alembic upgrade head)
python scripts/seed_demo_data.py
echo "done - run: make backend | make agents | make dashboard"
