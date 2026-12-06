"""Find your apps, the database side: which hosts SecFlash already has an app for, what each
hosting check found in its account with whether it's added already, the one entry an import names
(so only an address the account really lists can be imported), and dropping "not in SecFlash"
findings for apps added since the check.

Uses: app.models (App, CloudCheck, Server), worker.jobs.cloud.found.
Used by: app.routes (cloud, cloud_import), worker.jobs.cloud.run.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, CloudCheck, Server
from worker.jobs.cloud.found import APP, Entry, covered, host_of

NOT_IN_SECFLASH = "cloud.found.not_in_secflash."


def app_hosts(db: Session) -> set[str]:
    """The host of every app, whatever its state: a pending or paused app is still known."""
    return {host.lower() for host in db.scalars(select(App.host)) if host}


def _server_names(db: Session) -> set[str]:
    rows = db.execute(select(Server.name, Server.host)).all()
    return {str(value).lower() for row in rows for value in row if value}


def _found(row: CloudCheck | None) -> list[Entry]:
    found = (row.data or {}).get("found") if row else None
    return [e for e in found or [] if isinstance(e, dict)]


def entries(db: Session, row: CloudCheck | None) -> list[dict[str, Any]]:
    """What the newest check found in the account, each with whether SecFlash has it."""
    found = _found(row)
    if not found:
        return []
    hosts, servers = app_hosts(db), _server_names(db)
    out: list[dict[str, Any]] = []
    for entry in found:
        if entry.get("kind") == APP:
            added = covered(host_of(entry.get("address")), hosts)
        else:
            added = bool(
                {str(entry.get("address")).lower(), str(entry.get("name")).lower()} & servers
            )
        out.append({**entry, "added": added})
    return out


def lookup(db: Session, provider: str, address: str) -> Entry | None:
    """The app entry with this address in the provider's newest check, if it lists one."""
    for entry in _found(db.get(CloudCheck, provider)):
        if entry.get("kind") == APP and entry.get("address") == address:
            return entry
    return None


def still_missing(db: Session, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings without "not in SecFlash" ones whose app was added after the check."""
    if not any(str(f.get("check_id", "")).startswith(NOT_IN_SECFLASH) for f in findings):
        return findings
    hosts = app_hosts(db)

    def stale(finding: dict[str, Any]) -> bool:
        if not str(finding.get("check_id", "")).startswith(NOT_IN_SECFLASH):
            return False
        address = (finding.get("evidence") or {}).get("address")
        return covered(host_of(address), hosts)

    return [f for f in findings if not stale(f)]
