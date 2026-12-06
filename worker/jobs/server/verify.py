"""Runs one Verify job (kind server_verify): gathers what the asked items need, read-only, and
stores each item's status on its ServerProtection row.

- Inside facts: host-audit's posture file reads, on the box SecFlash runs on only.
- Outside facts: the SSH banner, the login methods SSH offers and (for the algorithms step)
  ssh-audit, all to the address the SSRF guard resolved. When the host isn't public (often
  localhost on the local box) the outside part is skipped with the reason, never guessed.
  WireGuard's alternatives read inside facts but need this look too (core.protections).
Not heavy (no Chromium, no ZAP), and it changes nothing on any server.
Uses: app.models, app.services.backups (the nightly file counts as a backup), core.protections,
core.targets, worker.jobs.server (hostaudit, outside, posture, sshaudit).
Used by: worker.main (job kind server_verify).
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job, Server, ServerProtection
from app.services import backups
from app.services.protections import KIND
from core.protections import BY_ID, looks_outside
from core.targets import TargetBlocked, resolve_checked
from worker.jobs.base import JobSkipped
from worker.jobs.server import hostaudit, outside, sshaudit
from worker.jobs.server.posture import EVALUATORS, Facts

__all__ = ["KIND", "run_verify"]


def gather_outside(server: Server, crypto: bool) -> dict[str, Any]:
    port = server.ssh_port
    try:
        addrs = resolve_checked(server.host, port)
    except TargetBlocked as exc:
        why = f"Couldn't check from the internet: {exc}."
        if server.is_local:
            why += " That runs once SECFLASH_BASE_URL is this server's public domain."
        return {"skipped": why, "port": port}
    addr = next((a for a in addrs if ":" not in a), addrs[0])
    out: dict[str, Any] = {"port": port, "banner": outside.ssh_banner(addr, port)}
    if out["banner"]:
        out["methods"] = outside.ssh_auth_methods(addr, port)
        if crypto:
            try:
                data = outside.ssh_algorithms(addr, port)
                out["ssh_audit"] = {"weak": sshaudit.weak_algorithms(data)}
            except sshaudit.SshAuditError as exc:
                out["ssh_audit_error"] = str(exc)[:300]
    return out


def gather(server: Server, ids: list[str]) -> Facts:
    items = [BY_ID[i] for i in ids]
    facts = Facts()
    if server.is_local and any(p.inside for p in items):
        if not hostaudit.configured():
            facts.inside_error = ""  # the evaluator's default note links the setup guide
        else:
            try:
                facts.inside = hostaudit.run_posture()
            except hostaudit.HostAuditError as exc:
                facts.inside_error = f"host-audit didn't answer: {str(exc)[:200]}"
    if any(looks_outside(p, server.is_local) for p in items):
        facts.outside = gather_outside(server, crypto="ssh_crypto" in ids)
    return facts


def run_verify(db: Session, job: Job) -> None:
    server = db.get(Server, int(job.payload["server_id"]))
    if server is None:
        raise JobSkipped("server no longer exists")
    ids = [i for i in job.payload.get("ids", []) if i in EVALUATORS]
    rows = {
        r.protection_id: r
        for r in db.scalars(
            select(ServerProtection).where(
                ServerProtection.server_id == server.id, ServerProtection.protection_id.in_(ids)
            )
        )
    }
    for pid in ids:
        if pid not in rows:
            rows[pid] = ServerProtection(server_id=server.id, protection_id=pid)
            db.add(rows[pid])
        rows[pid].verify_state = "running"
    db.commit()
    try:
        facts = gather(server, ids)
        if facts.inside is not None:  # SecFlash's own nightly file counts as a backup
            facts.inside = backups.with_local(db, facts.inside)
        results = {pid: EVALUATORS[pid](facts) for pid in ids}
    except Exception as exc:
        for row in rows.values():
            row.verify_state = "idle"
            row.status, row.detail = "unknown", f"Verify failed: {type(exc).__name__}"
            row.verified_at = utcnow()
        db.commit()
        raise
    now = utcnow()
    for pid, (status, detail, evidence) in results.items():
        row = rows[pid]
        row.status, row.detail, row.evidence = status, detail[:1000], evidence
        row.verified_at, row.verify_state = now, "idle"
    db.commit()
