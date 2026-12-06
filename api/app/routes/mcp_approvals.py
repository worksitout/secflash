"""MCP approvals for the dashboard (MCP → Approvals): the calls Ask first tools made that wait for
a person, and the recent answered ones; approve (the call runs now as its token, with its limits
and rules, and the result is kept for the assistant) or deny. Admins only, with the session
cookie and CSRF header like every dashboard change; the call runs with the token's person's
limits, not the approver's. Also here: the apps a danger-zone token approved over MCP, each
until an admin confirms it (attack-style checks over MCP stay off for it until then).

Uses: app.services (mcp_approvals, app_state), app.models (App, McpApproval, McpToken). Used
by: app.main
(web: McpPage's Approvals).
"""

import json
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import admin_user
from app.models import App, McpApproval, McpToken, User
from app.services import app_state
from app.services import mcp_approvals as approvals

router = APIRouter(prefix="/api/mcp-approvals", tags=["mcp"])

Status = Literal["pending", "running", "done", "failed", "denied", "expired"]
RECENT = 20
PREVIEW = 600  # characters of an approved call's result shown in the list


class ApprovalOut(BaseModel):
    id: int
    token_id: int
    token_name: str
    tool: str
    tool_label: str
    # read, change, scan or notify; empty for a tool that is gone.
    group: str
    # The tool's quiet note ("max 5 an hour").
    note: str
    # Exactly what runs on approval.
    arguments: dict[str, Any]
    status: Status
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None
    error: str | None
    # The start of the approved call's result as JSON; None until it ran.
    result_preview: str | None


class McpApprovedApp(BaseModel):
    """An app a danger-zone token approved over MCP, until an admin confirms it here."""

    id: int
    name: str
    # None for a repo-only app.
    url: str | None
    token_name: str
    approved_at: datetime | None


class ApprovalsOut(BaseModel):
    pending: list[ApprovalOut]
    recent: list[ApprovalOut]
    # Apps approved over MCP and not confirmed yet: look-only scans run on them, attack-style
    # checks over MCP don't.
    mcp_approved_apps: list[McpApprovedApp]


def _out(row: McpApproval, names: dict[int, str]) -> ApprovalOut:
    label, group, note = approvals.tool_label(row.tool)
    preview = None
    if row.result is not None:
        text = json.dumps(row.result, indent=2, ensure_ascii=False)
        preview = text if len(text) <= PREVIEW else text[:PREVIEW] + "\n…"
    return ApprovalOut(
        id=row.id,
        token_id=row.token_id,
        token_name=names.get(row.token_id, "Revoked token"),
        tool=row.tool,
        tool_label=label,
        group=group,
        note=note,
        arguments=row.arguments or {},
        status=row.status,  # type: ignore[arg-type]
        created_at=row.created_at,
        expires_at=row.expires_at,
        decided_at=row.decided_at,
        error=row.error,
        result_preview=preview,
    )


def _names(db: Session) -> dict[int, str]:
    return {i: n for i, n in db.execute(select(McpToken.id, McpToken.name)).all()}


@router.get("", response_model=ApprovalsOut)
def list_approvals(db: Session = Depends(get_db), _: User = Depends(admin_user)) -> ApprovalsOut:
    approvals.expire_old(db)
    db.commit()
    names = _names(db)
    pending = db.scalars(
        select(McpApproval).where(McpApproval.status == "pending").order_by(McpApproval.id)
    )
    recent = db.scalars(
        select(McpApproval)
        .where(McpApproval.status != "pending")
        .order_by(McpApproval.id.desc())
        .limit(RECENT)
    )
    apps = db.scalars(select(App).where(App.approved_via == "mcp").order_by(App.id))
    return ApprovalsOut(
        pending=[_out(r, names) for r in pending],
        recent=[_out(r, names) for r in recent],
        mcp_approved_apps=[
            McpApprovedApp(
                id=a.id,
                name=a.name,
                url=a.url,
                token_name=names.get(a.approved_token_id or 0, "Revoked token"),
                approved_at=a.approved_at,
            )
            for a in apps
        ],
    )


@router.post("/apps/{app_id}/confirm", status_code=204)
def confirm_app(app_id: int, db: Session = Depends(get_db), _: User = Depends(admin_user)) -> None:
    """An admin stands behind an approval a token made over MCP. Until then attack-style checks
    over MCP are refused for that app."""
    app = db.get(App, app_id)
    if app is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such app")
    try:
        app_state.confirm(db, app)
    except app_state.StateRefused as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    db.commit()


def _closed(exc: Exception) -> HTTPException:
    if isinstance(exc, LookupError):
        return HTTPException(status.HTTP_404_NOT_FOUND, "no such request")
    if isinstance(exc, approvals.NotAnAdmin):
        return HTTPException(status.HTTP_403_FORBIDDEN, str(exc))
    return HTTPException(status.HTTP_409_CONFLICT, str(exc))


@router.post("/{approval_id}/approve", response_model=ApprovalOut)
async def approve(approval_id: int, user: User = Depends(admin_user)) -> ApprovalOut:
    # async: the call runs as the token through the MCP tools (they only queue work, so this
    # stays a quick request); the service opens its own database sessions.
    try:
        await approvals.approve(approval_id, user.id)
    except (LookupError, approvals.ApprovalClosed, approvals.NotAnAdmin) as exc:
        raise _closed(exc) from exc
    return await approvals.run_in_db(lambda db: _out(db.get(McpApproval, approval_id), _names(db)))


@router.post("/{approval_id}/deny", response_model=ApprovalOut)
def deny(
    approval_id: int, db: Session = Depends(get_db), user: User = Depends(admin_user)
) -> ApprovalOut:
    try:
        row = approvals.deny(db, approval_id, user.id)
    except (LookupError, approvals.ApprovalClosed, approvals.NotAnAdmin) as exc:
        raise _closed(exc) from exc
    db.commit()
    return _out(row, _names(db))
