"""What the weekly digest says: for each app (not pending, not a preview) its score now and the
change over the week, how many issues were new, fixed or came back in the week, the top 3 next
steps (the report's built-in next steps, app.services.report_summary), uptime over the week and
open critical issues, with a link to the app in the dashboard, and the threats that didn't alert
at once; then the same as plain text for
email, ntfy and Telegram, and as JSON for the webhook. Never secret values, evidence or personal
data: next steps carry only the code, severity and a masked title (as the GitHub issues text).

Uses: app.models, app.services (reports, trends, gatus, text_mask, threats), core (codes,
host_facts, config), worker.jobs.uptime. Used by: worker.jobs.digest, tests.
"""

import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding, FindingEvent, Scan
from app.services import threats
from app.services.gatus import uptime_days
from app.services.text_mask import mask
from app.services.trends import open_counts
from core.config import get_settings
from core.host_facts import is_issue
from worker.jobs.uptime import endpoint_key

log = logging.getLogger("secflash.digest")

STEPS = 3
TITLE_CAP = 120
# ntfy and Telegram cut messages at about 4096; the rest is in the dashboard.
SHORT_CAP = 3500
RATIO = "∶"  # stands in for ":" while a title is masked (as worker.jobs.github_issue_text)

UptimeFn = Callable[[App], float | None]


def _base() -> str:
    return get_settings().secflash_base_url.rstrip("/")


def safe_title(text: str) -> str:
    """A title with tokens, emails and long values replaced; a "Type: detail" title is kept."""
    return mask(text.replace(":", RATIO), TITLE_CAP).replace(RATIO, ":")


def _week_uptime(app: App) -> float | None:
    if app.status == "paused":
        return None
    out = uptime_days(endpoint_key(app.id), 7)
    pct = out.get("percent") if out.get("available") else None
    return float(pct) if isinstance(pct, int | float) else None


def _score(db: Session, app_id: int, before: datetime | None = None) -> int | None:
    """The overall score of the newest finished report (before `before` when given)."""
    q = (
        select(Scan)
        .where(Scan.app_id == app_id, Scan.status == "done", Scan.kind != "recheck")
        .order_by(Scan.finished_at.desc(), Scan.id.desc())
    )
    if before is not None:
        q = q.where(Scan.finished_at < before)
    for scan in db.scalars(q.limit(20)):
        overall = ((scan.summary or {}).get("report_scores") or {}).get("overall")
        if isinstance(overall, int):
            return overall
    return None


def _changes(db: Session, app_id: int, since: datetime, until: datetime) -> dict[str, int]:
    """Issues first seen, fixed and back again in the week (one each, host facts left out)."""
    rows = db.execute(
        select(FindingEvent.kind, Finding.id, Finding.check_id, Finding.severity)
        .join(Finding, Finding.id == FindingEvent.finding_id)
        .where(
            Finding.app_id == app_id,
            FindingEvent.kind.in_(("first_seen", "fixed", "came_back")),
            FindingEvent.at > since,
            FindingEvent.at <= until,
        )
    ).all()
    seen: dict[str, set[int]] = {"first_seen": set(), "fixed": set(), "came_back": set()}
    for kind, fid, check_id, sev in rows:
        if is_issue(check_id, sev):
            seen[kind].add(fid)
    return {
        "new": len(seen["first_seen"] - seen["came_back"]),
        "fixed": len(seen["fixed"]),
        "came_back": len(seen["came_back"]),
    }


def _steps(db: Session, app: App) -> list[dict[str, Any]]:
    """The top next steps of the newest finished report: code, severity and a masked title."""
    from app.services.reports import build_report  # heavy; only the worker builds digests

    scan = db.scalars(
        select(Scan)
        .where(Scan.app_id == app.id, Scan.status == "done", Scan.kind != "recheck")
        .order_by(Scan.finished_at.desc(), Scan.id.desc())
        .limit(1)
    ).first()
    if scan is None:
        return []
    try:
        steps = (build_report(db, scan, app).get("summary") or {}).get("next_steps") or []
    except Exception as exc:  # one app's report never stops the digest
        log.warning("digest: next steps for app %s failed: %s", app.id, exc)
        return []
    return [
        {
            "code": s.get("code"),
            "severity": s.get("severity"),
            "title": safe_title(str(s.get("title") or "")),
            "issue_url": f"{_base()}/issues/{s['finding_id']}" if s.get("finding_id") else None,
        }
        for s in steps[:STEPS]
    ]


def build(db: Session, now: datetime, uptime: UptimeFn | None = None) -> dict[str, Any]:
    """The digest of the 7 days up to `now`."""
    since = now - timedelta(days=7)
    uptime = uptime or _week_uptime
    apps = db.scalars(
        select(App)
        .where(App.status != "pending", App.parent_id.is_(None))
        .order_by(App.name, App.id)
    )
    base = _base()
    out: list[dict[str, Any]] = []
    for app in apps:
        now_score = _score(db, app.id)
        before = _score(db, app.id, since)
        out.append(
            {
                "id": app.id,
                "name": app.name,
                "url": app.url,
                "link": f"{base}/apps/{app.id}/overview",
                "score": now_score,
                "score_change": (
                    now_score - before if now_score is not None and before is not None else None
                ),
                **_changes(db, app.id, since, now),
                "open_critical": open_counts(db, app.id)["critical"],
                "uptime_percent": uptime(app),
                "next_steps": _steps(db, app),
            }
        )
    totals = {
        k: sum(int(a[k]) for a in out) for k in ("new", "fixed", "came_back", "open_critical")
    }
    return {
        "since": since.isoformat(),
        "until": now.isoformat(),
        "apps": out,
        "totals": {"apps": len(out), **totals},
        "threats": {
            **threats.digest_part(db),
            "link": f"{base}/monitoring/threats",
        },
        "dashboard_url": f"{base}/",
    }


def _date(iso: str) -> str:
    d = datetime.fromisoformat(iso)
    return f"{d.day} {d:%b %Y}"


def title(d: dict[str, Any], *, test: bool = False) -> str:
    t = d["totals"]
    crit = f"{t['open_critical']} open critical"
    head = f"Weekly digest: {t['apps']} app{'s' if t['apps'] != 1 else ''}, {crit}"
    return f"Test: {head}" if test else head


def _change(n: int | None) -> str:
    if n is None:
        return ""
    if n == 0:
        return " (no change this week)"
    return f" ({'+' if n > 0 else ''}{n} this week)"


def _app_text(a: dict[str, Any]) -> str:
    score = (
        f"Score {a['score']}{_change(a['score_change'])}"
        if a["score"] is not None
        else ("No finished report yet")
    )
    week = f"{a['new']} new, {a['fixed']} fixed, {a['came_back']} came back"
    parts = [score, week, f"{a['open_critical']} open critical"]
    if a["uptime_percent"] is not None:
        parts.append(f"uptime {a['uptime_percent']:g}%")
    lines = [f"{a['name']} ({a['url']})", " · ".join(parts)]
    if a["next_steps"]:
        lines.append("Next steps:")
        lines += [
            f"{i}. [{s['severity']}] {s['title']} ({s['code']})"
            for i, s in enumerate(a["next_steps"], 1)
        ]
    lines.append(a["link"])
    return "\n".join(lines)


def _threats_text(d: dict[str, Any]) -> str:
    """The threats that didn't alert at once. Empty when nothing matched."""
    t = d.get("threats") or {}
    n, maybe = int(t.get("affects") or 0), int(t.get("may_affect") or 0)
    if not n and not maybe:
        return ""
    parts = [f"{n} threat{' affects' if n == 1 else 's affect'} you"]
    if t.get("exploited"):
        parts.append(f"{t['exploited']} exploited in the wild")
    if maybe:
        parts.append(f"{maybe} may affect you")
    lines = [", ".join(parts)]
    lines += [f"- {i['ref']}: {safe_title(str(i['title']))}" for i in t.get("top") or []]
    lines.append(str(t.get("link") or ""))
    return "\n".join(lines)


def text(d: dict[str, Any], *, cap: int | None = None) -> str:
    """The digest as plain text. With `cap`, apps that don't fit are counted, not listed."""
    t = d["totals"]
    head = (
        f"SecFlash weekly digest, {_date(d['since'])} to {_date(d['until'])}\n"
        f"{t['apps']} apps · {t['open_critical']} open critical · {t['new']} new · "
        f"{t['fixed']} fixed · {t['came_back']} came back"
    )
    tail = f"Open the dashboard: {d['dashboard_url']}"
    if not d["apps"]:
        return f"{head}\n\nNo apps yet.\n\n{tail}"
    threat_text = _threats_text(d)
    parts = [head, threat_text] if threat_text else [head]
    left = len(d["apps"])
    for a in d["apps"]:
        block = _app_text(a)
        if cap is not None and len("\n\n".join([*parts, block, tail])) + 40 > cap:
            break
        parts.append(block)
        left -= 1
    if left:
        parts.append(f"...and {left} more app{'s' if left != 1 else ''} in the dashboard.")
    parts.append(tail)
    return "\n\n".join(parts)


def short_text(d: dict[str, Any]) -> str:
    return text(d, cap=SHORT_CAP)
