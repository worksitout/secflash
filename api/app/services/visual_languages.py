"""Code read, for the Visuals page: the source files the newest code scan read, per language
(patterns.files), each with its share of them and the tools that read it there (a tool counts
only when its scanners line says it ran). Languages with no file are left out.

code_read() is pure; app_code_read() reads the database.
Uses: app.models, app.services (visuals, check_results), core.scan_notes (LANG_NAMES),
worker.jobs.code_patterns (TOOL_LANGS). Used by: app.routes.visuals.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.models import App
from app.services.check_results import latest_result
from app.services.visuals import CODE_SCAN, code_facts
from core.scan_notes import LANG_NAMES
from worker.jobs.code_patterns import TOOL_LANGS

# Each pattern tool as a person would name it, in the order the table lists them.
TOOL_NAMES = {
    "eslint": "ESLint",
    "bandit": "Bandit",
    "gosec": "gosec",
    "opengrep": "Opengrep",
    "sfrules": "SecFlash rules",
}


def code_read(data: dict[str, Any] | None) -> dict[str, Any]:
    """The languages of one stored code scan result, the most files first."""
    data = data or {}
    patterns = data.get("patterns")
    files = patterns.get("files") if isinstance(patterns, dict) else None
    scanners = data.get("scanners") if isinstance(data.get("scanners"), dict) else {}
    ran = [t for t in TOOL_NAMES if str(scanners.get(t, "")).startswith("ran")]
    counts = {str(k): v for k, v in (files or {}).items() if isinstance(v, int) and v > 0}
    total = sum(counts.values())
    languages = [
        {
            "lang": lang,
            "name": LANG_NAMES.get(lang, lang),
            "files": n,
            "share": round(100 * n / total, 1),
            "read_by": [TOOL_NAMES[t] for t in ran if lang in TOOL_LANGS.get(t, ())],
        }
        for lang, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {"total": total, "languages": languages}


def app_code_read(db: Session, app: App) -> dict[str, Any]:
    newest = latest_result(db, app.id, CODE_SCAN)
    return {**code_facts(db, app), **code_read(newest.data if newest else None)}
