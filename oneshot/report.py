"""The one-shot scan's report: one plain data shape (as_data) and its three renderings, JSON, text
for the terminal and Markdown. Each finding carries its SF code and SecFlash's written guide
(core.codes: why it matters, the steps). It lists which checks ran, which couldn't, and which the
full product has that this scan never runs.

Uses: core.checks, core.codes, core.findings, oneshot.checks. Used by: oneshot.cli.
"""

import json
import re
from datetime import datetime
from typing import Any

from core.checks import CHECKS
from core.codes import resolve
from core.codes.guide import guide
from core.findings import SEVERITY_RANK, Severity
from oneshot.checks import COULD_NOT, PARTLY, SKIPPED, SPECS, CheckRun, Target, label_of, not_run

OWN_SITES = "Only scan sites you own or are allowed to test."
SEVERITY_WORDS = {"critical": "Fix now", "medium": "Fix soon", "info": "Good to know"}
STATUS_WORDS = {PARTLY: "partly", COULD_NOT: "couldn't check", SKIPPED: "skipped"}
ALSO_MISSING = (
    "Also only in the full SecFlash: scores, history and re-checks, uptime monitoring and alerts, "
    "server and hosting checks, and the MCP server for coding agents."
)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def as_data(target: Target, runs: list[CheckRun], at: datetime) -> dict[str, Any]:
    """The whole report as plain data: this is the JSON output, and what the text is written
    from. Passing results (severity ok) are not issues and are left out."""
    less = {s.kind: s.less for s in SPECS}
    found = [(r.kind, f) for r in runs for f in r.findings if f.severity != Severity.ok]
    found.sort(key=lambda kf: -SEVERITY_RANK[kf[1].severity])
    findings = []
    for kind, f in found:
        code = resolve(f.check_id, f.category)
        findings.append(
            {
                "code": code.code,
                "code_name": code.name,
                "check": kind,
                **f.model_dump(mode="json"),
                "guide": guide(f.check_id, f.category),
            }
        )
    checks = [
        {
            "kind": r.kind,
            "label": label_of(r.kind),
            "status": r.status,
            "note": r.note,
            "could_not_check": r.unchecked,
            "issues": sum(1 for kind, _ in found if kind == r.kind),
            "does_less_here": less[r.kind],
        }
        for r in runs
    ]
    return {
        "tool": "secflash-oneshot",
        "site": target.url,
        "scanned_at": at.isoformat(timespec="seconds"),
        "notice": OWN_SITES,
        "checks": checks,
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_WORDS},
        "findings": findings,
        "not_run": [
            {"kind": k, "label": CHECKS[k].label, "attack_style": CHECKS[k].attack}
            for k in not_run()
        ],
    }


def as_json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _plain(text: object) -> str:
    """Text from the site or DNS, safe for a terminal: no control characters."""
    return _CONTROL.sub(" ", str(text))


def _check_line(c: dict[str, Any]) -> str:
    if c["status"] in (COULD_NOT, SKIPPED):
        result = f"{STATUS_WORDS[c['status']].capitalize()}: {c['note']}"
    else:
        n = c["issues"]
        result = "no issues" if not n else f"{n} issue{'s' if n > 1 else ''}"
        if c["could_not_check"]:
            result += ". Couldn't check: " + "; ".join(c["could_not_check"])
    return f"{c['label']}: {_plain(result)}"


def _finding_lines(n: int, f: dict[str, Any], md: bool) -> list[str]:
    head = f"{n}. [{SEVERITY_WORDS[f['severity']]}] {f['code']} {_plain(f['title'])}"
    out = [f"### {head}", ""] if md else [head]
    pad = "" if md else "   "
    rows = [("Where", f["location"]), ("What", f["summary"]), ("Fix", f["fix"])]
    g = f["guide"]
    if g:
        rows.insert(2, ("Why", g["why"]))
    for name, value in rows:
        if value:
            text = _plain(value).replace("\n", "\n" + pad + "  ")
            out.append(f"{pad}{'- ' if md else ''}{name}: {text}")
    if g:
        out.append(f"{pad}{'- ' if md else ''}Steps:")
        out += [f"{pad}  {i}. {_plain(step)}" for i, step in enumerate(g["steps"], 1)]
    return [*out, ""]


def as_text(data: dict[str, Any], md: bool = False) -> str:
    """The report as text for the terminal, or as Markdown with md."""

    def heading(title: str) -> list[str]:
        return [f"## {title}", ""] if md else [title]

    item = "- " if md else "  "
    gap = [""] if md else []
    out = [("# " if md else "") + "SecFlash one-shot scan", *gap]
    out += [f"Site: {data['site']}", *gap, f"Scanned: {data['scanned_at']}", *gap]
    out += [data["notice"], "", *heading("Checks run")]
    out += [item + _check_line(c) for c in data["checks"]]
    counts = data["counts"]
    total = sum(counts.values())
    words = ", ".join(f"{counts[s]} {SEVERITY_WORDS[s].lower()}" for s in counts)
    out += ["", *heading(f"Issues: {total} ({words})" if total else "Issues: none found")]
    if total and not md:
        out.append("")
    for n, f in enumerate(data["findings"], 1):
        out += _finding_lines(n, f, md)
    if not total:
        out.append("")
    out += heading("Not run here (the full SecFlash has these)")
    for c in data["not_run"]:
        attack = " (attack-style: only from the dashboard, with a warning)"
        out.append(f"{item}{c['label']}{attack if c['attack_style'] else ''}")
    out += ["", *heading("Checks that do less here")]
    out += [
        f"{item}{c['label']}: {c['does_less_here']}" for c in data["checks"] if c["does_less_here"]
    ]
    out += ["", ALSO_MISSING]
    return "\n".join(out) + "\n"
