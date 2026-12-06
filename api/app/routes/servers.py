"""Servers: list (the local box is added on first read), add, view, edit, remove, start or read
an audit, and list protections or start their Verify (both background jobs on the queue, never
run inside the request).

Added hosts go through the SSRF guard's name check, so only public names and addresses can be
audited. The local box's host comes from SECFLASH_BASE_URL and it can't be removed.
Removing a server and its SSH port and schedule are admin only (app.services.roles).
Uses: core.targets, core.config, core.cloud_mode, core.findings, app.models, app.services
(events, expected_items, gatus, roles, server_audits, protections), worker.jobs.uptime (endpoint
names).
Used by: app.main.
"""

from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user, current_user
from app.models import Server, ServerAudit, User
from app.schemas.servers import (
    AuditFinding,
    ProtectionOut,
    ServerAuditOut,
    ServerCreate,
    ServerOut,
    ServerUpdate,
    VerifyIn,
)
from app.services import protections
from app.services.events import log_event
from app.services.expected_items import clear as clear_expected
from app.services.expected_items import server_scope
from app.services.expected_items import split as split_expected
from app.services.gatus import endpoint_uptime
from app.services.mcp_danger import log_danger
from app.services.roles import MEMBER_SERVER_FIELDS, check_member_fields
from app.services.server_audits import AuditRefused
from app.services.server_audits import start_audit as queue_audit
from core import cloud_mode
from core.config import get_settings
from core.targets import TargetBlocked, check_hostname
from worker.jobs.uptime import endpoint_key_for_server

router = APIRouter(prefix="/api/servers", tags=["servers"])


def normalize_host(raw: str) -> str:
    """Take a host name, IP or pasted URL and return just the lower-case host."""
    text = raw.strip()
    parts = urlsplit(text if "://" in text else "//" + text)
    if parts.username or parts.password:
        raise TargetBlocked("no user name or password in the address")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        raise TargetBlocked("missing host")
    check_hostname(host)
    return host


def ensure_local(db: Session) -> Server | None:
    """The box SecFlash runs on, created from SECFLASH_BASE_URL the first time it's needed. Its
    host follows that setting, so once a public domain replaces localhost the outside checks of
    this server can run. Never in the hosted version: that box is ours, not the customer's."""
    if not cloud_mode.host_checks_allowed():
        return None
    host = (urlsplit(get_settings().secflash_base_url).hostname or "localhost").lower()
    local = db.scalar(select(Server).where(Server.is_local.is_(True)))
    if local is None:
        local = Server(name="This server", host=host, is_local=True)
        db.add(local)
        db.commit()
    elif local.host != host and db.scalar(select(Server).where(Server.host == host)) is None:
        local.host = host
        db.commit()
    return local


def listed_servers(db: Session) -> list[Server]:
    """The servers to show, the local box first (hosted: without it)."""
    ensure_local(db)
    rows = select(Server).order_by(Server.is_local.desc(), Server.name)
    if not cloud_mode.host_checks_allowed():
        rows = rows.where(Server.is_local.is_(False))
    return list(db.scalars(rows))


def get_server_or_404(db: Session, server_id: int) -> Server:
    server = db.get(Server, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such server")
    return server


@router.get("", response_model=list[ServerOut])
def list_servers(db: Session = Depends(get_db), _: User = Depends(current_user)) -> list[Server]:
    return listed_servers(db)


@router.post("", response_model=ServerOut, status_code=201)
def add_server(
    body: ServerCreate, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> Server:
    try:
        server = new_server(db, body.name, body.host, body.ssh_port)
    except TargetBlocked as exc:
        raise HTTPException(422, str(exc)) from exc
    except ServerTaken as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()
    return server


class ServerTaken(Exception):
    pass


def new_server(
    db: Session, name: str, host: str, ssh_port: int, *, token: tuple[int, str] | None = None
) -> Server:
    """Add a server by host name or IP, through the SSRF guard's name check. TargetBlocked for a
    host that can't be audited, ServerTaken for one already added. `token`: the MCP danger-zone
    token that did it (id, name), so the log names it."""
    host = normalize_host(host)
    if db.scalar(select(Server).where(Server.host == host)) is not None:
        raise ServerTaken("this server is already added")
    server = Server(name=name.strip(), host=host, ssh_port=ssh_port)
    db.add(server)
    db.flush()
    message = f"Server {server.name} ({host}) added"
    if token:
        log_danger(
            db,
            "server_added",
            message,
            token=token,
            permission="manage",
            target=f"server {server.id} ({host})",
        )
    else:
        log_event(db, "server_added", message, actor="user")
    return server


@router.get("/{server_id}", response_model=ServerOut)
def get_server(
    server_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> Server:
    return get_server_or_404(db, server_id)


@router.patch("/{server_id}", response_model=ServerOut)
def update_server(
    server_id: int,
    body: ServerUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> Server:
    server = get_server_or_404(db, server_id)
    changed = {k for k, v in body.model_dump().items() if v is not None}
    check_member_fields(user, changed, MEMBER_SERVER_FIELDS, "these server settings")
    if body.name is not None:
        if not body.name.strip():
            raise HTTPException(422, "a server needs a name")
        server.name = body.name.strip()
    if body.ssh_port is not None:
        server.ssh_port = body.ssh_port
    if body.schedule_hours is not None:
        server.schedule_hours = body.schedule_hours
    db.commit()
    return server


@router.delete("/{server_id}", status_code=204)
def delete_server(
    server_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)
) -> None:
    server = get_server_or_404(db, server_id)
    if server.is_local:
        raise HTTPException(status.HTTP_409_CONFLICT, "SecFlash's own server can't be removed")
    log_event(db, "server_removed", f"Server {server.name} removed", actor="user")
    clear_expected(db, server_scope(server.id))
    db.delete(server)
    db.commit()


@router.post("/{server_id}/audits", response_model=ServerAuditOut, status_code=201)
def start_audit(
    server_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> ServerAudit:
    server = get_server_or_404(db, server_id)
    try:
        audit = queue_audit(db, server)
    except AuditRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()
    return audit


@router.get("/{server_id}/audits/latest", response_model=ServerAuditOut | None)
def latest_audit(
    server_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> ServerAuditOut | None:
    """The newest audit, with what's marked as expected in `expected`, not in `findings`."""
    get_server_or_404(db, server_id)
    audit = db.scalar(
        select(ServerAudit)
        .where(ServerAudit.server_id == server_id)
        .order_by(ServerAudit.id.desc())
        .limit(1)
    )
    if audit is None:
        return None
    out = ServerAuditOut.model_validate(audit)
    shown, expected = split_expected(db, server_scope(server_id), audit.findings)
    out.findings = [AuditFinding.model_validate(f) for f in shown]
    out.expected = [AuditFinding.model_validate(f) for f in expected]
    return out


@router.get("/{server_id}/uptime")
def server_uptime(
    server_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    """Whether the server answers, from Gatus. The box SecFlash runs on can't watch itself."""
    server = get_server_or_404(db, server_id)
    if server.is_local:
        return {"available": False, "local": True}
    return endpoint_uptime(endpoint_key_for_server(server.id))


@router.get("/{server_id}/protections", response_model=list[ProtectionOut])
def list_protections(
    server_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> list[dict[str, Any]]:
    return protections.states(db, get_server_or_404(db, server_id))


@router.post("/{server_id}/protections/verify", response_model=list[ProtectionOut], status_code=202)
def verify_protections(
    server_id: int,
    body: VerifyIn,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[dict[str, Any]]:
    """Queue a read-only Verify of some or all items. Members may: it changes nothing."""
    server = get_server_or_404(db, server_id)
    try:
        protections.start_verify(db, server, body.ids)
    except protections.VerifyBusy as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    return protections.states(db, server)
