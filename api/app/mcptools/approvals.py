"""The get_approvals MCP tool: the calling token's own Ask first requests (never another token's),
or one of them with its outcome once a person answered it in SecFlash (the approved call's result,
why it failed, or that it was denied). Reading an answered request's outcome collects it, so the
same call made again asks afresh.

Uses: app.mcptools.common, app.models.McpApproval, app.services.mcp_approvals.
Used by: app.mcp_server.
"""

from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.mcptools.common import READ, caller, run_db
from app.models import McpApproval
from app.services import mcp_approvals as approvals


def _brief(row: McpApproval) -> dict[str, Any]:
    return {
        "approval_id": row.id,
        "tool": row.tool,
        "arguments": row.arguments,
        "status": row.status,
        "created_at": row.created_at.isoformat(),
        "expires_at": row.expires_at.isoformat(),
        "decided_at": row.decided_at.isoformat() if row.decided_at else None,
    }


def register(mcp: MCPServer) -> None:
    @mcp.tool(
        title="Get approvals",
        description="Your calls that wait for the owner's OK (tools set to Ask first). No "
        "approval_id: your requests, newest first (status pending, running, done, failed, denied "
        "or expired). approval_id: that request, and once answered its outcome (what the "
        "approved call returned), error, or that it was denied. Repeating the original call "
        "gives the same outcome.",
        annotations=READ,
    )
    async def get_approvals(
        approval_id: Annotated[int | None, Field(description="One request.")] = None,
        limit: Annotated[int, Field(description="How many to list, 1 to 50.")] = 20,
    ) -> dict[str, Any]:
        token_id, _name = caller()

        def q(db: Session) -> dict[str, Any]:
            if approval_id is not None:
                row = approvals.for_token(db, token_id, approval_id)
                out = _brief(row)
                if row.status == "done":
                    out["outcome"] = row.result
                elif row.status == "failed":
                    out["error"] = row.error
                elif row.status == "pending":
                    out["note"] = "Still waiting for the owner. Ask again later."
                if row.status in approvals.ANSWERED and row.collected_at is None:
                    row.collected_at = utcnow()
                return out
            approvals.expire_old(db)
            rows = db.scalars(
                select(McpApproval)
                .where(McpApproval.token_id == token_id)
                .order_by(McpApproval.id.desc())
                .limit(max(1, min(limit, 50)))
            )
            return {"approvals": [_brief(r) for r in rows]}

        return await run_db(q)
