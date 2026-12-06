"""The AI tab of Inventory: the AI SDKs, models, agent frameworks, agent tools and MCP servers the
newest code scan found in the repo (worker.jobs.code_ai), each marked new when the code scan
before it didn't list it. The issues under the tab come from the issues API (check prefix
code.agent.). Nothing here reaches out.
Uses: app.models (CheckResult), app.services.check_results.
Used by: app.routes.inventory, app.services.inventory_lists (the tab's count), tests.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, CheckResult
from app.services.check_results import latest_result

SECTIONS = ("sdks", "models", "frameworks", "tools", "mcp")
ISSUE_PREFIX = "code.agent."


def _key(section: str, row: dict[str, Any]) -> str:
    if section in ("sdks", "frameworks"):
        return f"{section}:{row.get('label')}"
    if section == "models":
        return f"models:{row.get('name')}"
    return f"{section}:{row.get('file')}:{row.get('name')}"


def keys(ai: dict[str, Any] | None) -> set[str]:
    return {
        _key(s, row) for s in SECTIONS for row in (ai or {}).get(s) or [] if isinstance(row, dict)
    }


def count(code_scan: dict[str, Any] | None) -> int:
    ai = (code_scan or {}).get("ai")
    return len(keys(ai)) if isinstance(ai, dict) else 0


def _previous(db: Session, app: App, newest: CheckResult) -> dict[str, Any] | None:
    """The AI list of the code scan before the newest one, if that scan read AI at all."""
    rows = db.scalars(
        select(CheckResult)
        .where(
            CheckResult.app_id == app.id,
            CheckResult.source == "code_scan",
            CheckResult.id < newest.id,
        )
        .order_by(CheckResult.id.desc())
        .limit(1)
    )
    for row in rows:
        ai = (row.data or {}).get("ai")
        return ai if isinstance(ai, dict) else None
    return None


def build(db: Session, app: App) -> dict[str, Any]:
    row = latest_result(db, app.id, "code_scan")
    data = (row.data or {}) if row is not None else {}
    ai = data.get("ai") if isinstance(data.get("ai"), dict) else None
    out: dict[str, Any] = {
        "read": ai is not None,
        "repo": data.get("repo") or "",
        "commit": str(data.get("commit") or "")[:7],
        "code_at": row.at.isoformat() if row is not None else "",
        "new": 0,
        "compared": False,
        **{s: [] for s in SECTIONS},
    }
    if ai is None or row is None:
        return out
    before = _previous(db, app, row)
    known = keys(before) if before is not None else None
    for section in SECTIONS:
        rows = []
        for item in ai.get(section) or []:
            if not isinstance(item, dict):
                continue
            new = known is not None and _key(section, item) not in known
            rows.append({**item, "new": new})
            out["new"] += new
        out[section] = rows
    out["compared"] = known is not None
    return out
