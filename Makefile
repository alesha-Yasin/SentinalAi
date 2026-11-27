.PHONY: up down backend agents dashboard migrate seed test lint

# Run these targets inside the activated virtual environment (.venv). The Python tools are started
# as `python -m <tool>` so that they use the interpreter of that environment and not another
# Python installation on the PATH.

up:
	docker compose up -d postgres redis

down:
	docker compose down

backend:
	cd backend && python -m pip install -e ".[dev]" && python -m uvicorn app.main:app --reload --port 8000

agents:
	cd agents && python -m pip install -e . && python -m agents.run all

dashboard:
	cd dashboard && npm install && npm run dev

migrate:
	cd backend && python -m alembic upgrade head

seed:
	python scripts/seed_demo_data.py

test:
	cd backend && python -m pytest -q
	cd agents && python -m pytest -q
	cd ml && python -m pytest -q

lint:
	python -m ruff check backend agents ml scripts && python -m black --check backend agents ml scripts
