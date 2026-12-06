"""The customer version of a report: what a client who asks "were you tested?" may be handed.
Scores per group, counts by severity (and per confidence level), what was checked and what was
not, the checks that ran with how each ended, and the numbers-only summary. Built field by field
from fixed names and numbers, so nothing found is carried over: no title, location, path,
software version, evidence or secret.
It never says the site is safe; it says what ran and how many issues were found.

Uses: app.services.report_summary (counts_summary), core.confidence. A pure function of the built
report (app.services.reports.build_report). Used by: app.services.report_pdf (the render bundle).
"""

from typing import Any

from app.services.report_summary import counts_summary
from core.confidence import LEVELS

SEVERITIES = ("critical", "medium", "info")
CHECKED = "checked"
NOT_CHECKED = "not_checked"


def _int(v: Any) -> int:
    return int(v) if isinstance(v, int) and not isinstance(v, bool) else 0


def _counts(found: Any) -> dict[str, int]:
    found = found if isinstance(found, dict) else {}
    return {k: _int(found.get(k)) for k in SEVERITIES}


def _levels(found: Any) -> dict[str, dict[str, int]]:
    """Per severity, how many issues are at each confidence level: numbers only."""
    found = found if isinstance(found, dict) else {}
    return {
        k: {w: _int(n) for w, n in (found.get(k) or {}).items() if w in LEVELS and _int(n) > 0}
        if isinstance(found.get(k), dict)
        else {}
        for k in SEVERITIES
    }


def _score(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _subs(group: dict[str, Any]) -> list[dict[str, Any]]:
    subs = [s for d in group.get("devices") or [] for s in d.get("subgroups") or []]
    return subs + (group.get("subgroups") or []) + (group.get("shared") or [])


def _parts(group: dict[str, Any]) -> list[dict[str, str]]:
    """Each part of a group once, by its fixed name: checked, not checked, or how its check ended
    (the outcome's short label, never its note: a note can quote an error or an address)."""
    out: dict[str, dict[str, str]] = {}
    for s in _subs(group):
        outcome = s.get("outcome") or {}
        if outcome.get("kind") not in (None, "done"):  # crashed, blocked, cut short...
            part = {"state": str(outcome["kind"]), "label": str(outcome.get("label") or "")}
        elif s.get("ran"):
            part = {"state": CHECKED, "label": "Checked"}
        else:
            part = {"state": NOT_CHECKED, "label": "Not checked"}
        out.setdefault(str(s["name"]), {"name": str(s["name"]), **part})
    for skipped in group.get("not_checked") or []:
        name = str(skipped["name"])
        out.setdefault(name, {"name": name, "state": NOT_CHECKED, "label": "Not checked"})
    return list(out.values())


def _group(group: dict[str, Any]) -> dict[str, Any]:
    return {
        "key": str(group["key"]),
        "name": str(group["name"]),
        "blurb": str(group.get("blurb") or ""),
        "score": _score(group.get("score")),
        "counts": _counts(group.get("counts")),
        "passed_count": _int(group.get("passed_count")),
        "parts": _parts(group),
    }


def _check(line: dict[str, Any]) -> dict[str, Any]:
    outcome = line.get("outcome") or {}
    return {
        "label": str(line.get("label") or ""),
        "attack": bool(line.get("attack")),
        "outcome": str(outcome.get("kind") or "done"),
        "outcome_label": str(outcome.get("label") or "Done"),
    }


def customer_view(report: dict[str, Any]) -> dict[str, Any]:
    """The report with everything found left out, for the customer PDF."""
    app = report.get("app") or {}
    meta = report.get("report") or {}
    overall = report.get("overall") or {}
    return {
        # The host only: a repo-only app has none, and its repo's name stays out.
        "app": {"name": str(app.get("name") or ""), "host": str(app.get("host") or "")},
        "report": {
            "id": str(meta.get("id") or ""),
            "kind_label": str(meta.get("kind_label") or ""),
            "started_at": meta.get("started_at"),
            "finished_at": meta.get("finished_at"),
            "attack": bool(meta.get("attack")),
        },
        "overall": {
            "score": _score(overall.get("score")),
            "groups_counted": _int(overall.get("groups_counted")),
            "groups_total": _int(overall.get("groups_total")),
        },
        "severity": _counts(report.get("severity")),
        "severity_confidence": _levels(report.get("severity_confidence")),
        "groups": [_group(g) for g in report.get("groups") or []],
        "not_checked": [str(g["name"]) for g in report.get("not_checked") or []],
        "checks": [_check(line) for line in report.get("ran") or []],
        "summary": counts_summary(report),
    }
