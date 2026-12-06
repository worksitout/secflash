"""Compared with the parent: what a preview's report has that its parent app doesn't, and the other
way round, so a pull request's preview can be held back when it adds a critical issue the live site
doesn't have. Issues match by check (check_id) and path, ignoring the host: the same missing header
on /login of the preview and of the live site is one issue. The parent's side is its issues open
now, which is what its newest report shows. Host facts and repeats of our own checks are left out,
as in What changed. A parent that never finished a report has nothing to compare with, so every
preview issue counts as new (a CI gate fails safe).

Uses: app.models, core.codes, core.host_facts. Used by: app.services.reports (parent_compare on a
preview's report), app.mcptools.scans (get_scans), secflash-cli through MCP.
"""

from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding, Scan
from core.codes import resolve
from core.host_facts import is_issue

SEVERITIES = ("critical", "medium", "info")
LISTED = 100


def where(location: str, host: str) -> str:
    """A finding's location without its host: the path (with query and fragment) of a URL, or the
    text with the app's host replaced (a DNS or certificate finding names the bare host)."""
    loc = (location or "").strip()
    parts = urlsplit(loc)
    if parts.scheme in ("http", "https") and parts.netloc:
        out = parts.path or "/"
        if parts.query:
            out += "?" + parts.query
        if parts.fragment:
            out += "#" + parts.fragment
        return out
    return loc.lower().replace(host.lower(), "{host}") if host else loc.lower()


def _open(db: Session, app: App) -> list[Finding]:
    rows = db.scalars(
        select(Finding)
        .where(Finding.app_id == app.id, Finding.status == "open")
        .order_by(Finding.id)
    )
    return [f for f in rows if is_issue(f.check_id, f.severity)]


def _line(f: Finding) -> dict[str, Any]:
    code = resolve(f.check_id, f.category)
    return {
        "finding_id": f.id,
        "code": code.code if code else None,
        "check_id": f.check_id,
        "title": f.title,
        "severity": f.severity,
        "location": f.location,
    }


def _sorted(rows: list[Finding]) -> list[Finding]:
    return sorted(
        rows, key=lambda f: (SEVERITIES.index(f.severity) if f.severity in SEVERITIES else 9, f.id)
    )


def parent_compare(db: Session, preview: App) -> dict[str, Any] | None:
    """The comparison for a preview's report; None for an app that isn't a preview."""
    if preview.parent_id is None:
        return None
    parent = db.get(App, preview.parent_id)
    if parent is None:
        return None
    newest = db.scalar(
        select(Scan.id)
        .where(Scan.app_id == parent.id, Scan.status == "done")
        .order_by(Scan.id.desc())
        .limit(1)
    )
    mine = _open(db, preview)
    theirs = _open(db, parent) if newest is not None else []
    key_mine = {(f.check_id, where(f.location, preview.host or "")) for f in mine}
    key_theirs = {(f.check_id, where(f.location, parent.host or "")) for f in theirs}
    new = _sorted(
        [f for f in mine if (f.check_id, where(f.location, preview.host or "")) not in key_theirs]
    )
    gone = _sorted(
        [f for f in theirs if (f.check_id, where(f.location, parent.host or "")) not in key_mine]
    )
    return {
        "parent_id": parent.id,
        "parent_name": parent.name,
        "parent_url": parent.url,
        "parent_scan_id": newest,
        "parent_scanned": newest is not None,
        "new_vs_parent_counts": {k: sum(1 for f in new if f.severity == k) for k in SEVERITIES},
        "new_vs_parent": [_line(f) for f in new[:LISTED]],
        "only_on_parent_counts": {k: sum(1 for f in gone if f.severity == k) for k in SEVERITIES},
        "only_on_parent": [_line(f) for f in gone[:LISTED]],
    }
