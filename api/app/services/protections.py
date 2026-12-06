"""Protections and harden steps of one server: the registry (core.protections) merged with each
item's last Verify, and starting a Verify. Verify runs on the job queue (job kind server_verify,
worker.jobs.server.verify), never inside the request, and only reads: nothing here changes a host.

Uses: core.protections, app.models (Server, ServerProtection), app.services.events,
worker.queue.
Used by: app.routes.servers, app.mcptools.servers, worker.jobs.server.verify.
"""

from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Server, ServerProtection
from app.services.events import log_event
from core.protections import (
    BY_ID,
    REGISTRY,
    Protection,
    applies,
    looks_outside,
    verifiable_ids,
)
from worker.queue import enqueue

KIND = "server_verify"
STALE_VERIFY = timedelta(minutes=10)  # a Verify stuck longer (the worker died) can be re-run
LOCAL_ONLY = (
    "Part of SecFlash's own stack, so it only exists on the box SecFlash runs on (This server)."
)
INSIDE_ONLY = (
    "Only visible from inside a server, and SecFlash can look inside only the box it runs on. "
    "Follow the steps on that server; Verify works on This server."
)


class VerifyBusy(Exception):
    pass


def _rows(db: Session, server_id: int) -> dict[str, ServerProtection]:
    rows = db.scalars(select(ServerProtection).where(ServerProtection.server_id == server_id))
    return {r.protection_id: r for r in rows}


def _busy(row: ServerProtection | None) -> bool:
    if row is None or row.verify_state == "idle" or row.verify_requested_at is None:
        return False
    return row.verify_requested_at > utcnow() - STALE_VERIFY


def _not_checkable(p: Protection, is_local: bool) -> tuple[str, str] | None:
    if p.unavailable:
        return "unavailable", p.unavailable
    if applies(p, is_local):
        return None
    return "not_applicable", LOCAL_ONLY if p.local_only else INSIDE_ONLY


def _checks(p: Protection, is_local: bool) -> str:
    """How Verify looks: "inside", "outside", "inside and outside" or "" (it can't here)."""
    looks = (("inside", p.inside and is_local), ("outside", looks_outside(p, is_local)))
    parts = [x for x, on in looks if on]
    return " and ".join(parts)


def item_out(p: Protection, server: Server, row: ServerProtection | None) -> dict[str, Any]:
    fixed = _not_checkable(p, server.is_local)
    status, detail = fixed or (
        (row.status, row.detail) if row else ("unknown", "Not verified yet.")
    )
    return {
        "id": p.id,
        "kind": p.kind,
        "name": p.name,
        "what": p.what,
        "ram": p.ram,
        "checks": _checks(p, server.is_local),
        "verifiable": fixed is None,
        "steps": [{"label": s.label, "cmd": s.cmd} for s in p.steps],
        "test_steps": [{"label": s.label, "cmd": s.cmd} for s in p.test_steps],
        "docs": p.docs,
        "alternative_to": p.alternative_to,
        "status": status,
        "detail": detail,
        "evidence": row.evidence if row and fixed is None else {},
        "verified_at": row.verified_at if row and fixed is None else None,
        "verifying": fixed is None and _busy(row),
    }


def states(db: Session, server: Server) -> list[dict[str, Any]]:
    rows = _rows(db, server.id)
    return [item_out(p, server, rows.get(p.id)) for p in REGISTRY]


def start_verify(
    db: Session, server: Server, ids: list[str] | None = None, *, actor: str = "user"
) -> list[str]:
    """Queue one Verify job for these items (all verifiable ones when ids is None). Items this
    server can't check are skipped; refused while any of them is already being verified."""
    allowed = verifiable_ids(server.is_local)
    wanted = allowed if ids is None else [i for i in dict.fromkeys(ids) if i in allowed]
    unknown = [i for i in ids or [] if i not in BY_ID]
    if unknown:
        raise ValueError(f"unknown protection: {', '.join(unknown)}")
    if not wanted:
        raise ValueError("nothing on this server can be verified for that")
    rows = _rows(db, server.id)
    if any(_busy(rows.get(i)) for i in wanted):
        raise VerifyBusy("a Verify of this is already running")
    now = utcnow()
    for pid in wanted:
        row = rows.get(pid)
        if row is None:
            row = ServerProtection(server_id=server.id, protection_id=pid)
            db.add(row)
        row.verify_state, row.verify_requested_at = "queued", now
    db.flush()
    enqueue(db, KIND, {"server_id": server.id, "ids": wanted}, max_attempts=1)
    names = ", ".join(BY_ID[i].name for i in wanted) if len(wanted) < 3 else f"{len(wanted)} items"
    log_event(db, "server_verify_started", f"Verify on {server.name}: {names}", actor=actor)
    return wanted


def summary(db: Session, server: Server) -> list[dict[str, Any]]:
    """The short form for MCP: id, name, status, detail, verified_at, and what it replaces."""
    return [
        {
            "id": s["id"],
            "kind": s["kind"],
            "name": s["name"],
            "alternative_to": s["alternative_to"],
            "status": s["status"],
            "detail": s["detail"],
            "verified_at": s["verified_at"].isoformat() if s["verified_at"] else None,
        }
        for s in states(db, server)
    ]
