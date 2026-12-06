"""The report's built-in summary, written from the report's own data with no AI model: 2 to 4 short
sentences (the group scores, what needs fixing now and soon, what changed since the last report,
where to start, also as `points`: the same as short labelled lines the dashboard shows as
bullets), the next steps (the 3 to 5 open issues to fix first, each with its SF code and the
row key the report jumps to) and one line on what wasn't checked or didn't finish cleanly (in the
plain words app.services.report_runs / plain_errors already gave each outcome). A live report gets
a progress line instead. Every report has it.
Uses: nothing (a pure function of the built report). Used by: app.services.reports (the report's
`summary`), app.services.report_customer (counts_summary), app.mcptools.scans,
app.mcptools.export.
"""

from typing import Any

SOURCE = "built-in"
LIVE = ("queued", "running", "cancelling")
MAX_STEPS = 5
TITLES_NAMED = 2  # name the issues to fix now when there are at most this many
SEV_RANK = {"critical": 0, "medium": 1, "info": 2}
# Ties between issues of the same severity: the group whose problems cost the most goes first.
GROUP_WEIGHT = {"security": 0, "exposure": 1, "email": 2, "speed": 3}
# Outcomes worth a word, worst first (app.services.report_runs.ORDER without done and
# not_applicable: a check that doesn't apply to the app isn't a gap).
PROBLEMS = ["crashed", "failed", "setup", "blocked", "partial"]
# How a check ended, after its name ("Load test was stopped"), by the outcome's label.
ENDED = {
    "Ran out of memory": "ran out of memory",
    "Crashed": "crashed",
    "Couldn't run": "couldn't run",
    "Needs setup": "needs setup",
    "Stopped": "was stopped",
    "Blocked": "was blocked",
    "Partial": "was cut short",
}


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _and(items: list[str]) -> str:
    """A list in words: A; A and B; A, B and C. With a comma before the last "and" when a name has
    its own, as in Email and domain."""
    if len(items) <= 1:
        return "".join(items)
    comma = "," if any(" and " in i for i in items) else ""
    return f"{', '.join(items[:-1])}{comma} and {items[-1]}"


def _rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Every open row once (both Speed devices hold the same row). A re-check is about its one
    issue, so only its own row counts."""
    if (report.get("scan") or {}).get("kind") == "recheck":
        return list(report.get("compact_rows") or [])
    out: dict[str, dict[str, Any]] = {}
    for g in report.get("groups") or []:
        subs = [s for d in g.get("devices") or [] for s in d.get("subgroups") or []]
        subs += (g.get("subgroups") or []) + (g.get("shared") or [])
        for s in subs:
            for r in s.get("rows") or []:
                out.setdefault(r["key"], r)
    return list(out.values())


def _epss(ev: dict[str, Any]) -> float:
    try:
        return float(ev.get("epss") or 0)
    except (TypeError, ValueError):
        return 0.0


def _order(row: dict[str, Any]) -> tuple[Any, ...]:
    """Severity, then known exploited (kev) and the exploit odds (epss) when the evidence has them,
    then the group, then the points it costs (next_steps sorts newest first before this)."""
    ev = row.get("evidence") or {}
    return (
        SEV_RANK.get(row.get("severity", ""), 9),
        0 if ev.get("kev") else 1,
        -_epss(ev),
        GROUP_WEIGHT.get(row.get("group", ""), 9),
        -int(row.get("points") or 0),
    )


def next_steps(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The open issues to fix first (fix now and fix soon only), at most MAX_STEPS."""
    names = {g["key"]: g["name"] for g in report.get("groups") or []}
    back = {c.get("key") for c in ((report.get("changes") or {}).get("came_back") or [])}
    rows = [
        r
        for r in _rows(report)
        if r.get("severity") in ("critical", "medium") and r.get("status", "open") == "open"
    ]
    # Newest first, then the order (a stable sort keeps the newest first among equals).
    rows.sort(key=lambda r: (str(r.get("first_seen") or ""), r.get("code", "")), reverse=True)
    rows.sort(key=_order)
    steps = []
    for r in rows[:MAX_STEPS]:
        ev = r.get("evidence") or {}
        steps.append(
            {
                "key": r["key"],
                "code": r.get("code"),
                "title": r.get("title", ""),
                "severity": r["severity"],
                "group": r.get("group"),
                "group_name": names.get(r.get("group", ""), r.get("group", "")),
                "finding_id": r.get("id"),
                "finding_ids": list(r.get("finding_ids") or ([r["id"]] if "id" in r else [])),
                "kev": bool(ev.get("kev")),
                "epss": _epss(ev) or None,
                "came_back": r["key"] in back,
                "is_new": bool(r.get("is_new")),
            }
        )
    return steps


def _scores(report: dict[str, Any]) -> str | None:
    scored = [g for g in report.get("groups") or [] if isinstance(g.get("score"), int)]
    if not scored:
        return None
    if len(scored) == 1:
        g = scored[0]
        return f"{g['name']} scored {g['score']} out of 100."
    overall = (report.get("overall") or {}).get("score")
    parts = ", ".join(f"{g['name']} {g['score']}" for g in scored)
    return f"Overall {overall} out of 100: {parts}." if overall is not None else f"{parts}."


def _where(report: dict[str, Any], sev: str, n: int) -> str:
    """Where the issues of one severity are: ", both in Security" or " (Security 2, Speed 1)"."""
    per = [
        (g["name"], int((g.get("counts") or {}).get(sev) or 0)) for g in report.get("groups") or []
    ]
    per = [(name, k) for name, k in per if k]
    if len(per) == 1:
        word = "in" if n == 1 else ("both in" if n == 2 else "all in")
        return f", {word} {per[0][0]}"
    if len(per) > 1:
        return " (" + ", ".join(f"{name} {k}" for name, k in per) + ")"
    return ""


def _issues(
    report: dict[str, Any], steps: list[dict[str, Any]], *, name: bool = True
) -> tuple[str, bool]:
    """The fix-now and fix-soon sentence, and whether it already named the first step. With
    name off it never names an issue (the customer PDF)."""
    sev = report.get("severity") or {}
    now, soon, info = (int(sev.get(k) or 0) for k in ("critical", "medium", "info"))
    if now:
        verb = "needs" if now == 1 else "need"
        where = _where(report, "critical", now)
        text = f"{_plural(now, 'issue', 'issues')} {verb} fixing now{where}"
        named = name and now <= TITLES_NAMED
        if named:
            titles = [s["title"] for s in steps if s["severity"] == "critical"][:now]
            text += ": " + _and(titles)
        if soon:
            text += f"; {soon} more to fix soon"
        return text + ".", named
    if soon:
        verb = "needs" if soon == 1 else "need"
        where = _where(report, "medium", soon)
        many = _plural(soon, "issue", "issues")
        return f"Nothing needs fixing now; {many} {verb} fixing soon{where}.", False
    if info:
        notes = _plural(info, "note is", "notes are")
        return f"Nothing needs fixing; {notes} good to know.", False
    return "Nothing needs fixing: everything this report checked passed.", False


def _changes(report: dict[str, Any]) -> str | None:
    ch = report.get("changes")
    if not ch:
        return None
    new, back, fixed = (len(ch.get(k) or []) for k in ("new", "came_back", "fixed"))
    if not (new or back or fixed):
        return "Nothing changed since the last report."
    parts = [
        f"{new} new" if new else "",
        f"{back} came back after a fix" if back else "",
        f"{fixed} fixed" if fixed else "",
    ]
    return "Since the last report: " + ", ".join(p for p in parts if p) + "."


def _start(step: dict[str, Any]) -> str:
    why = ""
    if step["kev"]:
        why = ": it is known to be exploited"
    elif step["came_back"]:
        why = ": it came back after being fixed"
    return f"Start with {step['title']} ({step['code']}){why}."


def _recheck(report: dict[str, Any]) -> str:
    rows = report.get("compact_rows") or []
    title = (report.get("report") or {}).get("title", "")
    if not rows:
        return "The re-check ran; the issue is no longer open."
    row = rows[0]
    if title.endswith("fixed") or row.get("status") == "fixed":
        return f"The re-check found {row['title']} ({row['code']}) fixed."
    return (
        f"The re-check found {row['title']} ({row['code']}) still open, so the fix hasn't "
        "taken effect yet."
    )


def _note(line: dict[str, Any]) -> str:
    o = line.get("outcome") or {}
    note = str(o.get("note") or "").strip().rstrip(".") or str(o.get("label", ""))
    if o.get("progress"):
        note = f"{note} ({o['progress']})"
    return note + "."


def _ended(line: dict[str, Any]) -> str:
    label = str(line["outcome"].get("label", ""))
    return f"{line['label']} {ENDED.get(label, label.lower())}"


def not_checked(report: dict[str, Any]) -> str | None:
    """One line on the groups this report didn't check and the checks that didn't finish cleanly
    (worst first, the worst one explained). A compact report (a re-check, one check) is narrow on
    purpose, so its missing groups aren't named."""
    out: list[str] = []
    groups = [g["name"] for g in report.get("not_checked") or []]
    if groups and (report.get("report") or {}).get("mode") != "compact":
        out.append(f"Not checked in this report: {_and(groups)}.")
    bad = [x for x in report.get("ran") or [] if (x.get("outcome") or {}).get("kind") in PROBLEMS]
    bad.sort(key=lambda x: PROBLEMS.index(x["outcome"]["kind"]))
    if len(bad) > 1:
        out.append(_and([_ended(x) for x in bad]) + ".")
    if bad:
        out.append(f"{bad[0]['label']}: {_note(bad[0])}")
    return " ".join(out) or None


def _points(
    report: dict[str, Any], steps: list[dict[str, Any]], issues: str, named: bool
) -> list[dict[str, str]]:
    """The same sentences as short labelled lines for the dashboard to show as bullets: the
    scores, what to fix, what changed and where to start, each split with " · " instead of
    commas."""
    out: list[dict[str, str]] = []
    scored = [g for g in report.get("groups") or [] if isinstance(g.get("score"), int)]
    if scored:
        overall = (report.get("overall") or {}).get("score")
        parts = [f"{g['name']} {g['score']}" for g in scored]
        if overall is not None and len(scored) > 1:
            parts.insert(0, f"Overall {overall} out of 100")
        out.append({"label": "Scores", "text": " · ".join(parts)})
    out.append({"label": "To fix", "text": issues.rstrip(".").replace("; ", " · ")})
    ch = report.get("changes")
    if ch:
        new, back, fixed = (len(ch.get(k) or []) for k in ("new", "came_back", "fixed"))
        moved = [
            f"{new} new" if new else "",
            f"{back} came back after a fix" if back else "",
            f"{fixed} fixed" if fixed else "",
        ]
        text = " · ".join(m for m in moved if m) or "Nothing changed"
        out.append({"label": "Since the last report", "text": text})
    if steps and not named:
        out.append(
            {
                "label": "Start with",
                "text": _start(steps[0]).removeprefix("Start with ").rstrip("."),
            }
        )
    return out


def counts_summary(report: dict[str, Any]) -> list[str]:
    """The summary's sentences that are only numbers: the scores, how many issues need fixing and
    what changed since the last report. No issue is named, so it is safe to hand to a customer."""
    issues, _ = _issues(report, [], name=False)
    return [s for s in (_scores(report), issues, _changes(report)) if s]


def build_summary(report: dict[str, Any]) -> dict[str, Any]:
    """The built-in summary of a built report (app.services.reports.build_report)."""
    scan = report.get("scan") or {}
    if scan.get("status") in LIVE:
        done = len(report.get("ran") or [])
        total = int((report.get("report") or {}).get("checks_count") or 0)
        return {
            "summary": f"Report in progress: {done} of {_plural(total, 'check', 'checks')} done.",
            "next_steps": [],
            "not_checked": None,
            "source": SOURCE,
        }
    steps = next_steps(report)
    if scan.get("kind") == "recheck":
        return {
            "summary": _recheck(report),
            "next_steps": steps,
            "not_checked": not_checked(report),
            "source": SOURCE,
        }
    issues, named = _issues(report, steps)
    sentences = [_scores(report), issues, _changes(report)]
    if steps and not named:
        sentences.append(_start(steps[0]))
    return {
        "summary": " ".join(s for s in sentences if s),
        "points": _points(report, steps, issues, named),
        "next_steps": steps,
        "not_checked": not_checked(report),
        "source": SOURCE,
    }
