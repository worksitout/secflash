"""Small read helpers for host-audit's inventory modules: a capped text read and a JSON read that
give an empty result on any error, so one unreadable file never stops the others.

Uses: json, pathlib. Used by: inventory.py, containers.py, accounts.py.
"""

import json
from pathlib import Path
from typing import Any

MAX_FILE = 2_000_000


def read(path: Path, limit: int = MAX_FILE) -> str:
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(read(path) or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}
