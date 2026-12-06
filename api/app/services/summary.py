"""Builds the per-app summary (scores, open issues, uptime, SSL days left, what changed)
and the Home page data (top 3 fixes, app cards, recent events).

Each score comes with what it rests on (score_basis); a group no report could ever score has
none, with the reason.
Uses: core.scoring, core.host_facts (facts about the host are not scored), app.models,
app.services (check_results, gatus, re_exposure, score_basis, visit_state).
Used by: app.routes.home.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.models import App, Event, Finding, SpeedRun
from app.services import visit_state
from app.services.check_results import latest_result
from app.services.gatus import endpoint_uptime
from app.services.projects import in_project
from app.services.re_exposure import score as re_exposure_score
from app.services.score_basis import score_basis
from core.host_facts import is_issue
from core.scoring import overall_of, scores
from worker.jobs.uptime import endpoint_key

SEV_ORDER = {"critical": 0, "medium": 1, "info": 2}


def speed_score(
    db: Session, app_id: int, strategy: str, scan_id: int | None = None
) -> float | None:
    """PageSpeed performance on one device: the average of each key page's newest run (of one
    scan when scan_id is given)."""
    q = select(SpeedRun.page_url, func.max(SpeedRun.id).label("id")).where(
        SpeedRun.app_id == app_id, SpeedRun.strategy == strategy
    )
    if scan_id is not None:
        q = q.where(SpeedRun.scan_id == scan_id)
    newest = q.group_by(SpeedRun.page_url).subquery()
    # Only the score: a run's details JSON is large and not read here.
    vals = [
        score
        for score in db.scalars(select(SpeedRun.score).join(newest, SpeedRun.id == newest.c.id))
        if score is not None
    ]
    return sum(vals) / len(vals) if vals else None


def app_summary(db: Session, app: App, *, with_uptime: bool = True) -> dict[str, Any]:
    # Facts about the host (Nuclei "detect" results) and Nuclei's repeat of the headers check are
    # neither scored nor counted (core.host_facts).
    # Counted in SQL per (category, severity, check): a thousand open rows come back as a few
    # dozen.
    open_rows = [
        (cat, sev)
        for cat, sev, check_id, n in db.execute(
            select(Finding.category, Finding.severity, Finding.check_id, func.count())
            .where(Finding.app_id == app.id, Finding.status == "open")
            .group_by(Finding.category, Finding.severity, Finding.check_id)
        ).all()
        if is_issue(check_id, sev)
        for _ in range(n)
    ]
    counts = {"critical": 0, "medium": 0, "info": 0}
    for _, sev in open_rows:
        counts[sev] = counts.get(sev, 0) + 1
    speed = speed_score(db, app.id, "mobile")
    if speed is None:  # only desktop was ever measured
        speed = speed_score(db, app.id, "desktop")
    uptime: dict[str, Any] = (
        endpoint_uptime(endpoint_key(app.id), periods=("30d",))
        if with_uptime
        else {"available": False}
    )
    up_map: dict[str, Any] = uptime.get("uptime") or {}
    up30 = up_map.get("30d") if uptime.get("known") else None
    email = latest_result(db, app.id, "email_dns")
    tls = latest_result(db, app.id, "tls")
    ssl_days = None
    if tls and (tls.data.get("certificate") or {}).get("not_after"):
        na = datetime.fromisoformat(tls.data["certificate"]["not_after"])
        ssl_days = (na - datetime.now(UTC)).days
    basis = score_basis(db, app.id)
    app_scores = scores(
        [(c, s) for c, s in open_rows],
        speed,
        up30,
        email is not None and not email.data.get("skipped"),
        re_exposure_score(db, app.id),
    )
    unscored = [k for k, b in basis.items() if b.get("no_score")]
    if unscored:
        # No report could look at what carries these: no issues found isn't a full score.
        for key in unscored:
            app_scores[key] = None
        app_scores["overall"] = overall_of(v for k, v in app_scores.items() if k != "overall")
    return {
        "app_id": app.id,
        "scores": app_scores,
        # Per score: {"ran", "of", "scan_id"} ("based on 6 of 9 checks") or {"no_score": why}.
        "score_basis": basis,
        "open_issues": counts,
        "uptime": {
            "available": uptime.get("available", False),
            "healthy": uptime.get("healthy"),
            "uptime_30d": up30,
            "days": uptime.get("days", []),
        },
        "ssl_days_left": ssl_days,
        "email_verdict": email.data.get("verdict_text") if email else None,
        # Set while the site's firewall blocks the page visit (app.services.visit_state).
        "visit_block": visit_state.visit_block(db, app.id),
    }


def top_fixes(db: Session, limit: int = 3, project_id: int | None = None) -> list[Finding]:
    """The worst open issues: severity first, within one severity the most confident, then the
    most recently seen. Ordered and cut in SQL
    (it used to load every open issue and sort them here)."""
    previews = select(App.id).where(App.parent_id.is_not(None))
    q = select(Finding).where(Finding.status == "open", Finding.app_id.not_in(previews))
    if project_id is not None:
        q = q.where(in_project(Finding.app_id, project_id))
    worst = case(*((Finding.severity == sev, rank) for sev, rank in SEV_ORDER.items()), else_=9)
    return list(
        db.scalars(
            q.order_by(
                worst, Finding.confidence.desc(), Finding.last_seen.desc(), Finding.id
            ).limit(limit)
        )
    )


def recent_events(db: Session, limit: int = 10, project_id: int | None = None) -> list[Event]:
    """Home's feed: events of open apps and of no app. The Logs page keeps the whole history."""
    of_open_apps = or_(Event.app_id.is_(None), Event.app_id.in_(select(App.id)))
    q = select(Event).where(of_open_apps).order_by(Event.id.desc()).limit(limit)
    if project_id is not None:
        q = q.where(in_project(Event.app_id, project_id))
    return list(db.scalars(q))
