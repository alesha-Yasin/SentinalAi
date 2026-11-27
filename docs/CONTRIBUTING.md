# Contributing

* Branches: `main` (stable), `dev` (integration), `feature/<module>-<name>`, `fix/<name>`, `docs/<name>`.
* Commits: Conventional Commits, e.g. `feat(detection): add isolation forest scoring`.
* Python: `ruff` + `black`, tests with `pytest`; run them inside the virtual environment as
  `python -m ruff`, `python -m black` and `python -m pytest`. Dashboard: `eslint` + `prettier`, `vitest`.
* Pull requests target `dev`; CI must pass. Link the issue (`Closes #12`).
* Never commit datasets, pcaps, models or secrets.
