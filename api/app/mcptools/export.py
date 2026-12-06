"""Report export for the get_scans MCP tool: one report as JSON, CSV (one row per open issue with
its SF code, OWASP categories, CWEs and NIST controls, a code finding's places as file:line,
formula-looking cells defused, with fix_order: its place in the built-in next steps) or Markdown
(the built-in summary, next steps, open issues per OWASP Top 10 category with a code finding's
data flows and what wasn't checked), returned as text. A PDF comes from the dashboard's print
button, so the export also gives that page's address.

Uses: core.config, core.code_flow, core.secret_places. Used by: app.mcptools.scans.
"""

import csv
import io
import json
from typing import Any, Literal

from core.code_flow import flow_texts, skipped_text
from core.config import get_settings
from core.secret_places import file_lines, place_lines, places_count, shown_place

Format = Literal["json", "csv", "markdown"]

CSV_COLUMNS = [
    "id",
    "code",
    "owasp",
    "cwe",
    "nist",
    "severity",
    "category",
    "title",
    "location",
    "lines",
    "status",
    "fix",
    "last_seen",
    "fix_order",
]


def _steps(report: dict[str, Any]) -> list[dict[str, Any]]:
    return list((report.get("summary") or {}).get("next_steps") or [])


def to_csv(report: dict[str, Any]) -> str:
    # Each issue's place in the built-in next steps (1 = fix it first), blank when it isn't one.
    order = {fid: i for i, s in enumerate(_steps(report), 1) for fid in s.get("finding_ids") or []}
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, extrasaction="ignore")
    w.writeheader()
    for f in report["open"]:
        # A leading =, +, - or @ would run as a formula in a spreadsheet; site text can hold one.
        row = {k: _cell(_joined(f.get(k))) for k in CSV_COLUMNS}
        row["fix_order"] = order.get(f.get("id"), "")
        # A code finding's places, "file:line" each (a pattern finding's lines in its file).
        if f.get("category") == "code":
            row["lines"] = _cell(" ".join(file_lines(f.get("evidence"))))
        w.writerow(row)
    return buf.getvalue()


def _joined(v: Any) -> Any:
    """A list (OWASP ids, CWE numbers) as one cell: "A02 A10"."""
    return " ".join(str(x) for x in v) if isinstance(v, list) else v


def _owasp_text(f: dict[str, Any]) -> str:
    return ", ".join(f"OWASP {cid}" for cid in f.get("owasp") or [])


def _cell(v: Any) -> Any:
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@"):
        return "'" + v
    return v


def _flow_md(evidence: dict[str, Any] | None) -> list[str]:
    """A code finding's data flows: per place, a numbered list from where request data comes in
    to the dangerous call."""
    lines: list[str] = []
    for flow in flow_texts(evidence):
        lines += ["", f"Flow to line {flow.line}:", ""]
        lines += [f"{i}. {label}: `{where}`" for i, (label, where) in enumerate(flow.steps, 1)]
        if flow.skipped:
            lines += ["", f"{skipped_text(flow.skipped).capitalize()}."]
    return lines


def _places_md(evidence: dict[str, Any] | None) -> list[str]:
    """A leaked key's places, when it is in more than one."""
    listed = place_lines(evidence)
    if not listed:
        return []
    return ["", f"Found in {places_count(evidence)} places:", "", *(f"- {p}" for p in listed)]


def to_markdown(report: dict[str, Any]) -> str:
    app, scan = report["app"], report["scan"]
    lines = [
        f"# SecFlash report: {app['name']}",
        "",
        f"{app.get('url') or app.get('repo') or ''} · scan {scan['id']} · "
        f"finished {scan.get('finished_at') or 'n/a'}",
        "",
    ]
    summary = report.get("summary") or {}
    if summary.get("summary"):
        lines += ["## Summary", "", summary["summary"], ""]
        if summary.get("not_checked"):
            lines += [summary["not_checked"], ""]

    lines += ["## Scores", ""]
    lines += [f"- {area}: {score}" for area, score in (report["scores"] or {}).items()]
    lines += ["", "## Next steps", ""]
    lines += [
        f"{i}. [{s['severity']}] {s['title']} ({s['code']}, {s['group_name']})"
        for i, s in enumerate(_steps(report), 1)
    ] or ["- Nothing to fix."]
    lines += ["", "## Fix first", ""]
    lines += [f"- [{f['severity']}] {f['title']}" for f in report["fix_first"]] or ["- Nothing."]
    owasp = report.get("owasp") or {}
    if owasp.get("categories"):
        lines += ["", f"## {owasp['title']}", ""]
        lines += [f"- {c['id']} {c['name']}: {c['count']} open" for c in owasp["categories"]]
        lines += ["", "Labels show which OWASP category an issue belongs to; not an audit."]
    lines += ["", f"## Open issues ({len(report['open'])})", ""]
    for f in report["open"]:
        lines.append(f"### [{f['severity']}] {f['title']}")
        lines.append("")
        facts = [f["category"], f.get("code") or "", _owasp_text(f)]
        where = shown_place(f.get("location") or "", f.get("evidence"))
        lines.append(" · ".join(x for x in facts if x) + f" · `{where}`")
        if f.get("fix"):
            lines += ["", f"Fix: {f['fix']}"]
        lines += _flow_md(f.get("evidence"))
        lines += _places_md(f.get("evidence"))
        lines.append("")
    if report["fixed_in_scan"]:
        lines += ["## Fixed in this scan", ""]
        lines += [f"- {f['title']}" for f in report["fixed_in_scan"]]
    return "\n".join(lines).rstrip() + "\n"


def export(report: dict[str, Any], host: str, scan_id: int, format: Format) -> dict[str, Any]:
    """One report as text in the asked format, with a file name and the dashboard page that
    saves it as PDF."""
    if format == "json":
        content = json.dumps(report, indent=2)
    elif format == "csv":
        content = to_csv(report)
    else:
        content = to_markdown(report)
    ext = {"json": "json", "csv": "csv", "markdown": "md"}[format]
    base = get_settings().secflash_base_url.rstrip("/")
    return {
        "scan_id": scan_id,
        "format": format,
        "filename": f"secflash-{host}-scan-{scan_id}.{ext}",
        "content": content,
        "print_url": f"{base}/reports/{scan_id}",
    }
