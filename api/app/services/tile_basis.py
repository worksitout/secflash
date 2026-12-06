"""What each App Overview tile is based on, for its one-line hint: when its checks last ran and in
which scan, how many open issues it counts, and how its score moved between the last two scans
(the scores each scan kept when it closed). The summary itself stays as it is for Home, reports
and MCP.

Uses: app.models, core.codes (each group's check kinds), core.scoring (which categories count),
core.host_facts (facts about the host aren't open issues).
Used by: app.routes.home (GET /api/apps/:id/summary).
"""

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding, Scan, SpeedRun
from app.services.check_results import BLOCKED
from core.codes import GROUPS
from core.host_facts import is_issue
from core.scoring import AREA_CATEGORIES

# Overview tile -> report group (core.codes) whose checks and stored score it follows.
TILE_GROUP = {"security": "security", "speed": "speed", "email": "email", "re_exposure": "exposure"}
# Open issues a tile counts, by category (the same ones its score takes points for).
TILE_CATEGORIES = {**AREA_CATEGORIES, "re_exposure": {"re"}}
# A check kind's results are stored under this source.
RESULT_SOURCE = {"zap_baseline": "zap", "zap_full": "zap"}


def _sources(group_key: str) -> set[str]:
    if group_key == "email":
        return {"email_dns"}  # the email score is the DNS records; tls only feeds domain expiry
    group = next(g for g in GROUPS if g.key == group_key)
    return {RESULT_SOURCE.get(k, k) for s in group.subgroups for k in s.sources}


def _latest(db: Session, app_id: int, sources: set[str]) -> CheckResult | None:
    return db.scalar(
        select(CheckResult)
        .where(
            CheckResult.app_id == app_id,
            CheckResult.source.in_(sources),
            # A look the site's firewall blocked saw nothing: the tile's age is the last real one.
            CheckResult.data[BLOCKED].as_string().is_(None),
        )
        .order_by(CheckResult.at.desc(), CheckResult.id.desc())
        .limit(1)
    )


def _scored_scans(db: Session, app_id: int) -> list[Scan]:
    """The last two finished scans (not re-checks) that kept their scores, newest first."""
    rows = db.scalars(
        select(Scan)
        .where(Scan.app_id == app_id, Scan.status == "done", Scan.kind != "recheck")
        .order_by(Scan.id.desc())
        .limit(10)
    )
    return [s for s in rows if (s.summary or {}).get("report_scores")][:2]


def _when(r: CheckResult | SpeedRun | None) -> dict[str, Any]:
    if r is None:
        return {"at": None, "scan_id": None}
    return {"at": r.at.isoformat(), "scan_id": r.scan_id}


def tile_basis(db: Session, app: App) -> dict[str, dict[str, Any]]:
    scans = _scored_scans(db, app.id)
    now_scores = scans[0].summary["report_scores"].get("groups", {}) if scans else {}
    before = scans[1].summary["report_scores"].get("groups", {}) if len(scans) > 1 else {}
    open_by_cat: dict[str, int] = {}
    for cat, sev, check_id, n in db.execute(
        select(Finding.category, Finding.severity, Finding.check_id, func.count())
        .where(Finding.app_id == app.id, Finding.status == "open")
        .group_by(Finding.category, Finding.severity, Finding.check_id)
    ).all():
        if is_issue(check_id, sev):  # host facts aren't open issues (core.host_facts)
            open_by_cat[cat] = open_by_cat.get(cat, 0) + n
    out: dict[str, dict[str, Any]] = {}
    for tile, group in TILE_GROUP.items():
        if tile == "speed":
            run = db.scalar(
                select(SpeedRun)
                .where(SpeedRun.app_id == app.id, SpeedRun.score.is_not(None))
                .order_by(SpeedRun.strategy != "mobile", SpeedRun.at.desc())
                .limit(1)
            )
            info = {**_when(run), "strategy": run.strategy if run else None}
        else:
            info = _when(_latest(db, app.id, _sources(group)))
        if tile in TILE_CATEGORIES:
            info["open"] = sum(open_by_cat.get(c, 0) for c in TILE_CATEGORIES[tile])
        a, b = now_scores.get(group), before.get(group)
        if isinstance(a, int) and isinstance(b, int):
            info["delta"] = a - b
            info["since_scan_id"] = scans[1].id
        out[tile] = info
    out["ssl"] = _when(_latest(db, app.id, {"tls"}))
    return out
