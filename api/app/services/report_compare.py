"""Compare two finished reports of one app, before vs after: the score per group, each issue as
New, Fixed, Still open, Came back or Ignored (one finding is one stable key: its fingerprint, so the
same issue on the same place in both), speed per page and device for the pages both measured, and
the checks that ran in only one of the two. Nothing is stored: each issue's state at the end of
each report is replayed from its timeline (finding_events), and an issue whose check didn't run in
both reports is counted as not compared instead of guessed. Host facts and ZAP repeats of our own
checks are left out, as in What changed. The older report (by when it finished) is "before".

Uses: app.models, app.services.reports (RESULT_SOURCE, report_code), core.checks, core.codes,
core.host_facts, core.scoring. Used by: app.routes.reports (the compare page and its export),
app.mcptools.scans (get_scans compare_to), app.services.report_compare_md.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding, FindingEvent, Job, Scan, SpeedRun
from app.services.reports import KIND_LABEL, RESULT_SOURCE, report_code
from core.checks import CHECKS
from core.codes import GROUPS, resolve
from core.host_facts import is_issue

SEVERITIES = ("critical", "medium", "info")
BUCKETS = ("new", "fixed", "came_back", "still_open", "ignored")
# How many issues each bucket lists in full (the counts are always complete).
LISTED = 500
METRICS = ("score", "lcp_ms", "fcp_ms", "tbt_ms", "cls", "si_ms", "total_bytes")
# A timeline event and the state it leaves the issue in.
STATE_AFTER = {
    "first_seen": "open",
    "came_back": "open",
    "reopened": "open",
    "unignored": "open",
    "fixed": "fixed",
    "marked_fixed": "fixed",
    "ignored": "ignored",
    "marked_expected": "expected",
    "snoozed": "snoozed",
    "woke": "open",
}


class CompareRefused(Exception):
    """Two reports that can't be compared; status is the HTTP status to answer with."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def pick(db: Session, scan_id: int, other_id: int) -> tuple[Scan, Scan]:
    """The two scans, checked: both exist, both finished, same app, not the same one.
    Returned as (before, after)."""
    if scan_id == other_id:
        raise CompareRefused(400, "pick another report: a report can't be compared with itself")
    scans = []
    for sid in (scan_id, other_id):
        s = db.get(Scan, sid)
        if s is None:
            raise CompareRefused(404, f"no report with id {sid}")
        if s.status != "done":
            raise CompareRefused(400, f"report {sid} is {s.status}: only finished reports compare")
        scans.append(s)
    a, b = scans
    if a.app_id != b.app_id:
        raise CompareRefused(400, "both reports must be of the same app")
    return (a, b) if _end(a) <= _end(b) else (b, a)


def _end(s: Scan) -> datetime:
    return s.finished_at or s.started_at or s.created_at


def _sources(db: Session, scan: Scan) -> dict[str, str]:
    """The finding sources whose check finished in this scan, with the check's label."""
    out: dict[str, str] = {}
    for kind in db.scalars(select(Job.kind).where(Job.scan_id == scan.id, Job.status == "done")):
        src = RESULT_SOURCE.get(kind, kind)
        out.setdefault(src, CHECKS[kind].label if kind in CHECKS else kind)
    return out


def _states(events: list[tuple[int, str, datetime]], at: datetime) -> dict[int, str]:
    """Each finding's state at a moment: the state its last event up to then left it in."""
    out: dict[int, str] = {}
    for fid, kind, when in events:  # sorted by time
        if when > at:
            continue
        if kind in STATE_AFTER:
            out[fid] = STATE_AFTER[kind]
    return out


def _side(s: Scan) -> dict[str, Any]:
    stored = (s.summary or {}).get("report_scores") or {}
    return {
        "scan_id": s.id,
        "report_id": report_code(s.id),
        "kind_label": KIND_LABEL.get(s.kind)
        or (CHECKS[s.kind].label if s.kind in CHECKS else s.kind),
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "finished_at": _end(s).isoformat(),
        "scores_kept": bool(stored),
    }


def _delta(a: Any, b: Any) -> int | None:
    return b - a if isinstance(a, int) and isinstance(b, int) else None


def _scores(before: Scan, after: Scan, src_a: set[str], src_b: set[str]) -> dict[str, Any]:
    """The group scores each report kept when it closed (an older scan without them has none).
    same_checks says whether the group's checks that ran are the same in both: when not (ZAP in
    one only, say), the two scores measure different things."""
    sa = (before.summary or {}).get("report_scores") or {}
    sb = (after.summary or {}).get("report_scores") or {}
    ga, gb = sa.get("groups") or {}, sb.get("groups") or {}
    groups = [
        {
            "key": g.key,
            "code": g.code,
            "name": g.name,
            "before": ga.get(g.key),
            "after": gb.get(g.key),
            "delta": _delta(ga.get(g.key), gb.get(g.key)),
            "same_checks": _feeds(g.key, src_a) == _feeds(g.key, src_b),
        }
        for g in GROUPS
    ]
    oa, ob = sa.get("overall"), sb.get("overall")
    return {"overall": {"before": oa, "after": ob, "delta": _delta(oa, ob)}, "groups": groups}


def _feeds(group_key: str, sources: set[str]) -> set[str]:
    """The sources in this set that feed a group (by job kind, as the report groups them)."""
    g = next(g for g in GROUPS if g.key == group_key)
    kinds = {k for s in g.subgroups for k in s.sources}
    return {src for src in sources if src in {RESULT_SOURCE.get(k, k) for k in kinds}}


def _line(f: Finding) -> dict[str, Any]:
    code = resolve(f.check_id, f.category)
    return {
        "finding_id": f.id,
        "code": code.code if code else None,
        "check_id": f.check_id,
        "title": f.title,
        "severity": f.severity,
        "location": f.location,
        "status_now": f.status,
    }


def _rank(f: Finding) -> tuple[int, str, int]:
    sev = SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9
    code = resolve(f.check_id, f.category)
    return (sev, code.code if code else "~", f.id)


def _issues(
    db: Session, app: App, before: Scan, after: Scan, both: set[str]
) -> tuple[dict[str, Any], int]:
    """Each issue in a bucket by its state at the end of each report, and how many issues (open in
    either) were not compared because their check didn't run in both."""
    findings = {f.id: f for f in db.scalars(select(Finding).where(Finding.app_id == app.id))}
    events = [
        (fid, kind, at)
        for fid, kind, at in db.execute(
            select(FindingEvent.finding_id, FindingEvent.kind, FindingEvent.at)
            .join(Finding, Finding.id == FindingEvent.finding_id)
            .where(Finding.app_id == app.id)
            .order_by(FindingEvent.at, FindingEvent.id)
        ).all()
    ]
    at_a = _states(events, _end(before))
    at_b = _states(events, _end(after))
    buckets: dict[str, list[Finding]] = {k: [] for k in BUCKETS}
    skipped = 0
    for fid, f in findings.items():
        a, b = at_a.get(fid), at_b.get(fid)
        if a != "open" and b != "open":
            continue  # not open in either report
        if not is_issue(f.check_id, f.severity):
            continue  # a fact about the host isn't new or fixed (core.host_facts)
        code = resolve(f.check_id, f.category)
        if code is not None and code.same_as:
            continue  # a ZAP repeat of one of our checks is that check's line
        if f.source not in both:
            skipped += 1
            continue
        if a == "open" and b == "open":
            buckets["still_open"].append(f)
        elif a == "open":
            buckets["ignored" if b in ("ignored", "expected", "snoozed") else "fixed"].append(f)
        elif a is None:
            buckets["new"].append(f)
        else:
            buckets["came_back"].append(f)
    out: dict[str, Any] = {"counts": {}}
    for k, rows in buckets.items():
        rows.sort(key=_rank)
        out[k] = [_line(f) for f in rows[:LISTED]]
        out["counts"][k] = {s: sum(1 for f in rows if f.severity == s) for s in SEVERITIES} | {
            "total": len(rows)
        }
    return out, skipped


def _speed(db: Session, before: Scan, after: Scan) -> dict[str, Any]:
    """Speed per page and device, side by side, for the pages both reports measured."""

    def runs(s: Scan) -> dict[tuple[str, str], SpeedRun]:
        rows = db.scalars(select(SpeedRun).where(SpeedRun.scan_id == s.id).order_by(SpeedRun.id))
        return {(r.page_url, r.strategy): r for r in rows}

    ra, rb = runs(before), runs(after)

    def metrics(r: SpeedRun) -> dict[str, Any]:
        return {m: getattr(r, m) for m in METRICS}

    pages = [
        {"page_url": k[0], "device": k[1], "before": metrics(ra[k]), "after": metrics(rb[k])}
        for k in sorted(ra.keys() & rb.keys(), key=lambda k: (k[1], k[0]))
    ]
    return {
        "pages": pages,
        "only_before": [{"page_url": u, "device": d} for u, d in sorted(ra.keys() - rb.keys())],
        "only_after": [{"page_url": u, "device": d} for u, d in sorted(rb.keys() - ra.keys())],
    }


def compare_reports(db: Session, scan_id: int, other_id: int) -> dict[str, Any]:
    """The comparison of two finished reports of one app (raises CompareRefused)."""
    before, after = pick(db, scan_id, other_id)
    app = db.get(App, before.app_id)
    if app is None:
        raise CompareRefused(404, "no such app")
    src_a, src_b = _sources(db, before), _sources(db, after)
    both = src_a.keys() & src_b.keys()
    issues, skipped = _issues(db, app, before, after, set(both))
    return {
        "app": {"id": app.id, "name": app.name, "url": app.url, "repo": app.repo},
        "before": _side(before),
        "after": _side(after),
        "scores": _scores(before, after, set(src_a), set(src_b)),
        "issues": issues,
        "speed": _speed(db, before, after),
        "checks": {
            "both": sorted(src_a[s] for s in both),
            "only_before": sorted(src_a[s] for s in src_a.keys() - both),
            "only_after": sorted(src_b[s] for s in src_b.keys() - both),
            "issues_not_compared": skipped,
        },
        "listed_max": LISTED,
    }
