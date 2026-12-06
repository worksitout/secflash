"""What an app's scores rest on, from the figures each report kept when it closed
(summary.report_scores: basis and no_score). Per score: how many of the group's checks looked in
the newest report that carried the group ("based on 6 of 9 checks"), or, when no report ever
scored the group and the newest one couldn't, why there is no score. A later report that
couldn't look moves nothing: the last report that did stays the basis.
Uses: app.models. Used by: app.services.summary (Home, App Overview, the app list, MCP get_app).
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Scan

# A score of the app summary -> the report group (core.codes) it follows.
SCORE_GROUP = {
    "security": "security",
    "speed": "speed",
    "email": "email",
    "re_exposure": "exposure",
}
LOOK_BACK = 30  # reports


def score_basis(db: Session, app_id: int) -> dict[str, dict[str, Any]]:
    """{score: {"ran", "of", "scan_id"}} or {score: {"no_score": why, "scan_id"}}. A score no
    report kept figures for (reports from before this existed) is left out."""
    # Only the report_scores part of each summary leaves the database, not the whole JSON.
    kept = [
        (scan_id, scores or {})
        for scan_id, scores in db.execute(
            select(Scan.id, Scan.summary["report_scores"])
            .where(Scan.app_id == app_id, Scan.status == "done", Scan.kind != "recheck")
            .order_by(Scan.id.desc())
            .limit(LOOK_BACK)
        )
    ]
    out: dict[str, dict[str, Any]] = {}
    for score, group in SCORE_GROUP.items():
        missing: dict[str, Any] | None = None
        for scan_id, scores in kept:
            basis = (scores.get("basis") or {}).get(group)
            if not basis or not basis.get("carried"):
                continue  # the group's main checks weren't part of that report
            why = (scores.get("no_score") or {}).get(group)
            if why:
                missing = missing or {"no_score": why, "scan_id": scan_id}
                continue
            out[score] = {"ran": basis["ran"], "of": basis["of"], "scan_id": scan_id}
            break
        else:
            if missing:
                out[score] = missing
    return out
