import sys
from pathlib import Path

ML_DIR = Path(__file__).resolve().parents[1]
# the ML scripts are run as `python ml/<script>.py`, so they import each other as top-level modules;
# registry.py uses the table definitions of the backend
for path in (ML_DIR, ML_DIR.parent / "backend"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
