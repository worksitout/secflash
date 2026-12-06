"""The comparison of two reports (app.services.report_compare) as a file: JSON (everything) or
Markdown (scores per group, the issue buckets, speed per page and device, what wasn't compared).
Site text (titles, locations) goes in as plain text; table cells have their pipes escaped.

Uses: app.services.report_compare (shape only). Used by: app.routes.reports (compare export).
"""

import json
from typing import Any, Literal

CompareFormat = Literal["json", "markdown"]

BUCKET_TITLE = {
    "new": "New",
    "came_back": "Came back",
    "fixed": "Fixed",
    "ignored": "Ignored, expected or snoozed since",
    "still_open": "Still open",
}
METRIC_TITLE = {
    "score": "Score",
    "lcp_ms": "LCP ms",
    "fcp_ms": "FCP ms",
    "tbt_ms": "TBT ms",
    "cls": "CLS",
    "si_ms": "Speed index ms",
    "total_bytes": "Bytes",
}


def _v(x: Any) -> str:
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:.3f}".rstrip("0").rstrip(".") if abs(x) < 10 else str(round(x))
    return str(x)


def _change(a: Any, b: Any) -> str:
    if not isinstance(a, int | float) or not isinstance(b, int | float):
        return ""
    d = b - a
    if d == 0:
        return "0"
    return ("+" if d > 0 else "") + _v(d)


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(c: dict[str, Any]) -> str:
    a, b = c["before"], c["after"]
    app = c["app"]
    lines = [
        f"# SecFlash compare: {app['name']}",
        "",
        f"{app.get('url') or app.get('repo') or ''} · "
        f"before {a['report_id']} ({a['finished_at']}) · "
        f"after {b['report_id']} ({b['finished_at']})",
        "",
        "## Scores",
        "",
        "| Group | Before | After | Change |",
        "|---|---|---|---|",
    ]
    o = c["scores"]["overall"]
    lines.append(
        f"| Overall | {_v(o['before'])} | {_v(o['after'])} | {_change(o['before'], o['after'])} |"
    )
    for g in c["scores"]["groups"]:
        note = "" if g["same_checks"] else " (different checks)"
        lines.append(
            f"| {g['name']}{note} | {_v(g['before'])} | {_v(g['after'])} | "
            f"{_change(g['before'], g['after'])} |"
        )
    issues = c["issues"]
    for key, title in BUCKET_TITLE.items():
        n = issues["counts"][key]["total"]
        lines += ["", f"## {title} ({n})", ""]
        rows = issues[key]
        lines += [
            f"- [{i['severity']}] {i['code'] or ''} {i['title']} · `{i['location'] or ''}`".replace(
                "  ", " "
            )
            for i in rows
        ] or ["- None."]
        if n > len(rows):
            lines.append(f"- ...and {n - len(rows)} more.")
    sp = c["speed"]
    lines += ["", "## Speed (pages both reports measured)", ""]
    if sp["pages"]:
        lines += [
            "| Page | Device | " + " | ".join(METRIC_TITLE.values()) + " |",
            "|---|---|" + "---|" * len(METRIC_TITLE),
        ]
        for p in sp["pages"]:
            cells = [f"{_v(p['before'][m])} → {_v(p['after'][m])}" for m in METRIC_TITLE]
            lines.append(f"| {_cell(p['page_url'])} | {p['device']} | " + " | ".join(cells) + " |")
    else:
        lines.append("No page was measured in both reports.")
    ch = c["checks"]
    lines += ["", "## Not compared", ""]
    lines.append(f"- Only in the before report: {', '.join(ch['only_before']) or 'none'}")
    lines.append(f"- Only in the after report: {', '.join(ch['only_after']) or 'none'}")
    lines.append(f"- Issues from those checks, not compared: {ch['issues_not_compared']}")
    only = len(sp["only_before"]) + len(sp["only_after"])
    if only:
        lines.append(f"- Speed pages measured in only one report: {only}")
    return "\n".join(lines).rstrip() + "\n"


def compare_file(c: dict[str, Any], host: str, format: CompareFormat) -> tuple[str, str]:
    """(content, file name) of a comparison."""
    content = json.dumps(c, indent=2) if format == "json" else to_markdown(c)
    ext = "json" if format == "json" else "md"
    name = f"secflash-{host}-compare-{c['before']['scan_id']}-{c['after']['scan_id']}.{ext}"
    return content, name
