"""Starts server audits (from the dashboard, the schedule or MCP) and alerts on what a finished
audit found that the one before it didn't, skipping what's marked as expected. The audit itself
runs on the job queue, never here.

Uses: app.models (Server, ServerAudit), app.services (alerts, alert_texts, events,
expected_items),
worker.queue.
Used by: app.routes.servers, app.mcptools.servers, worker.scheduling, worker.jobs.server.audit.
"""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Server, ServerAudit
from app.services.alert_texts import render
from app.services.alerts import create_alert, enabled_kinds
from app.services.events import log_event
from app.services.expected_items import marked, result_key, server_scope
from worker.queue import enqueue

STALE_AUDIT = timedelta(minutes=30)  # inside checks can take 20, unpatched packages 8 more
ALERT_SEVERITIES = {"critical", "medium"}


class AuditRefused(Exception):
    """Why an audit can't start, in plain words."""


class AuditBusy(AuditRefused):
    pass


def start_audit(
    db: Session,
    server: Server,
    *,
    scheduled: bool = False,
    mcp_token: tuple[int, str] | None = None,
) -> ServerAudit:
    """Queue an outside-in audit of one server. Refused while one is already queued or running.
    mcp_token (id, name) marks one started over MCP, so Activity and the hourly cap see it."""
    busy = db.scalar(
        select(ServerAudit).where(
            ServerAudit.server_id == server.id,
            ServerAudit.status.in_(("queued", "running")),
            # An audit stuck longer than this (the worker died mid-run) no longer blocks a new one.
            ServerAudit.created_at > utcnow() - STALE_AUDIT,
        )
    )
    if busy is not None:
        raise AuditBusy("an audit of this server is already running")
    audit = ServerAudit(server_id=server.id, kind="outside")
    db.add(audit)
    db.flush()
    enqueue(db, "server_audit", {"audit_id": audit.id, "server_id": server.id}, max_attempts=1)
    how, actor = (" on its schedule", "system") if scheduled else ("", "user")
    data: dict[str, Any] = {}
    if mcp_token is not None:
        how, actor, data = f" over MCP ({mcp_token[1]})", "mcp", {"token_id": mcp_token[0]}
    log_event(
        db, "server_audit_started", f"Audit of {server.name} started{how}", actor=actor, data=data
    )
    return audit


def uptime_alert(db: Session, server: Server, state: str) -> None:
    """Gatus says a server stopped answering or came back."""
    down = state == "triggered"
    kind = "server_down" if down else "server_up"
    if kind in enabled_kinds(db):
        title, message = render(db, kind, server=server.name, host=server.host)
        severity = "critical" if down else None
        # The link also keys the PagerDuty incident, so back up resolves down whatever the title.
        create_alert(db, kind, title, message, severity=severity, link=f"/servers/{server.id}")


def latest_audit_at(db: Session, server_id: int) -> datetime | None:
    return db.scalar(
        select(ServerAudit.created_at)
        .where(ServerAudit.server_id == server_id)
        .order_by(ServerAudit.id.desc())
        .limit(1)
    )


def alert_new_issues(db: Session, server: Server, audit: ServerAudit) -> None:
    """One alert when this audit found critical or medium issues the last finished audit didn't.
    A server's first audit stays quiet, like an app's first scan. Items marked as expected don't
    count."""
    if "server_new_issue" not in enabled_kinds(db):
        return
    prev = db.scalar(
        select(ServerAudit)
        .where(
            ServerAudit.server_id == server.id,
            ServerAudit.status == "done",
            ServerAudit.id != audit.id,
        )
        .order_by(ServerAudit.id.desc())
        .limit(1)
    )
    if prev is None:
        return
    skip = {result_key(f) for f in prev.findings} | marked(db, server_scope(server.id))
    new = [
        f
        for f in audit.findings
        if f.get("severity") in ALERT_SEVERITIES and result_key(f) not in skip
    ]
    if not new:
        return
    title, message = render(
        db,
        "server_new_issue",
        "one" if len(new) == 1 else "many",
        server=server.name,
        count=len(new),
        issue=str(new[0].get("title", "")),
        issues="; ".join(str(f.get("title", "")) for f in new[:5]),
    )
    create_alert(
        db,
        "server_new_issue",
        title,
        message,
        severity="critical" if any(f.get("severity") == "critical" for f in new) else "medium",
    )
