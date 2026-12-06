"""A report "by control": for each NIST SP 800-53 Rev. 5 control a check in the scan looks at, the
checks that ran, the open findings, those fixed in the 30 days before the report, and the CWE
classes those checks look for. Evidence of what was checked and found, nothing more. Also the
same table as a CSV file, and what the evidence pack PDF lists (each check with its time and what
it saw, each finding with its code, status and dates).
Uses: app.models, core.codes (and its controls), core.checks, core.host_facts.
Used by: app.routes.reports (GET .../controls), app.services.report_pdf (the evidence pack).
"""

import csv
import io
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.mcptools.export import _cell as safe_cell
from app.models import App, Finding, Job, Scan
from core.codes import CODES, GROUPS, Code, group_for, row_code
from core.codes.controls import (
    control,
    control_sort_key,
    cwe_title,
    cwe_version,
    nist_title,
    nist_version,
    weakness,
)
from core.host_facts import is_issue

WINDOW = timedelta(days=30)
_REPORT_GROUPS = frozenset(g.code for g in GROUPS)
CSV_COLUMNS = [
    "control",
    "name",
    "family",
    "checks_that_ran",
    "open_findings",
    "fixed_in_30_days",
    "open_codes",
    "weakness_classes",
]


def code_kinds(c: Code) -> frozenset[str]:
    """The check kinds that can find this code: its own sources, else its subgroup's."""
    if c.sources:
        return frozenset(c.sources)
    return frozenset(group_for(c).subgroup(c.subgroup).sources)


def _labelled() -> list[Code]:
    """Report codes with a control. A ZAP repeat is its own code's row, so it's left out."""
    return [c for c in CODES if c.group_code in _REPORT_GROUPS and c.nist and not c.same_as]


def _finding(f: Finding, code: Code) -> dict[str, Any]:
    return {
        "id": f.id,
        "code": code.code,
        "title": f.title,
        "severity": f.severity,
        "status": f.status,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "fixed_at": f.fixed_at.isoformat() if f.fixed_at else None,
    }


def _runs(db: Session, report: dict[str, Any]) -> list[dict[str, Any]]:
    """The report's What ran lines, each with the time its check started."""
    scan_id = report["scan"]["id"]
    started: dict[str, datetime | None] = {}
    for job in db.scalars(select(Job).where(Job.scan_id == scan_id).order_by(Job.id)):
        started[job.kind] = job.locked_at or job.created_at
    out = []
    for r in report.get("ran") or []:
        at = started.get(r["kind"])
        out.append(
            {
                "kind": r["kind"],
                "label": r["label"],
                "started_at": at.isoformat() if at else None,
                "duration_s": r.get("duration_s"),
                "outcome": (r.get("outcome") or {}).get("kind", ""),
                "note": r.get("note") or "",
            }
        )
    return out


def by_control(db: Session, scan: Scan, app: App, report: dict[str, Any]) -> dict[str, Any]:
    """The table. `report` is build_report's answer for this scan (its What ran lines)."""
    runs = _runs(db, report)
    ran = {r["kind"] for r in runs}
    labels = {r["kind"]: r["label"] for r in runs}
    end = scan.finished_at or utcnow()

    def counted(f: Finding) -> Code | None:
        code = row_code(f.check_id, f.category)
        if code is None or code.same_as or not code.nist or not is_issue(f.check_id, f.severity):
            return None
        return code if code_kinds(code) & ran else None

    open_rows = db.scalars(
        select(Finding)
        .where(Finding.app_id == app.id, Finding.status == "open")
        .order_by(Finding.id)
    )
    fixed_rows = db.scalars(
        select(Finding)
        .where(
            Finding.app_id == app.id,
            Finding.status == "fixed",
            Finding.fixed_at >= end - WINDOW,
            Finding.fixed_at <= end,
        )
        .order_by(Finding.id)
    )
    found: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for kind, rows in (("open", open_rows), ("fixed", fixed_rows)):
        for f in rows:
            code = counted(f)
            if code is None:
                continue
            for cid in code.nist:
                found.setdefault(cid, {"open": [], "fixed": []})[kind].append(_finding(f, code))

    checks: dict[str, set[str]] = {}
    classes: dict[str, set[int]] = {}
    for c in _labelled():
        kinds = code_kinds(c) & ran
        if not kinds:
            continue
        for cid in c.nist:
            checks.setdefault(cid, set()).update(kinds)
            classes.setdefault(cid, set()).update(c.cwe)

    rows_out = []
    for cid in sorted(checks, key=control_sort_key):
        ctl = control(cid)
        if ctl is None:
            continue
        hits = found.get(cid, {"open": [], "fixed": []})
        rows_out.append(
            {
                "id": ctl.id,
                "name": ctl.name,
                "family": ctl.family,
                "checks": [
                    {"kind": k, "label": labels[k]}
                    for k in sorted(checks[cid], key=lambda k: labels[k])
                ],
                "open": len(hits["open"]),
                "fixed": len(hits["fixed"]),
                "cwe": [
                    {"id": w.id, "name": w.name}
                    for w in (weakness(n) for n in sorted(classes.get(cid, ())))
                    if w is not None
                ],
                "findings": hits["open"] + hits["fixed"],
            }
        )
    return {
        "title": nist_title(),
        "version": nist_version(),
        "cwe_title": cwe_title(),
        "cwe_version": cwe_version(),
        "window_days": WINDOW.days,
        "report_id": report["report"]["id"],
        "app": {"name": app.name, "host": app.host or ""},
        "started_at": report["report"].get("started_at"),
        "finished_at": report["report"].get("finished_at"),
        "controls": rows_out,
        "runs": runs,
    }


def controls_csv(view: dict[str, Any]) -> str:
    """One row per control, the table as shown, cells that look like formulas defused."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS)
    w.writeheader()
    for row in view["controls"]:
        open_codes = sorted({f["code"] for f in row["findings"] if f["status"] == "open"})
        w.writerow(
            {
                "control": row["id"],
                "name": safe_cell(row["name"]),
                "family": row["family"],
                "checks_that_ran": safe_cell("; ".join(c["label"] for c in row["checks"])),
                "open_findings": row["open"],
                "fixed_in_30_days": row["fixed"],
                "open_codes": " ".join(open_codes),
                "weakness_classes": " ".join(f"CWE-{w['id']}" for w in row["cwe"]),
            }
        )
    return buf.getvalue()
