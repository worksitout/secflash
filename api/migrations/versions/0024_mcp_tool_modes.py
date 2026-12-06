"""MCP tool modes: each tool is Allow, Ask first or Block per token. A custom token's ticked
`tools` list becomes a `modes` map (ticked → allow; unticked tools are missing, which is block),
on tokens and on unanswered OAuth sign-ins alike; the read and full presets keep their names (read:
reads allow, the rest block; full: everything allow) and "careful" is a new preset. Adds the
mcp_approvals table for the calls an Ask first tool makes.

On this branch it follows 0022; at the merge it is re-pointed to the newest revision before it.

Revision ID: 0024
Revises: 0023
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0024"
down_revision: str | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("mcp_tokens", "mcp_oauth_requests")


def _table(name: str) -> sa.TableClause:
    return sa.table(
        name,
        sa.column("id"),
        sa.column("scope", sa.String),
        sa.column("tools", sa.JSON),
        sa.column("modes", sa.JSON),
    )


def upgrade() -> None:
    conn = op.get_bind()
    for name in TABLES:
        op.add_column(name, sa.Column("modes", sa.JSON(), nullable=True))
        t = _table(name)
        rows = conn.execute(sa.select(t.c.id, t.c.tools).where(t.c.scope == "custom")).all()
        for row_id, tools in rows:
            modes = dict.fromkeys(tools or [], "allow")
            conn.execute(sa.update(t).where(t.c.id == row_id).values(modes=modes))
        op.drop_column(name, "tools")

    op.create_table(
        "mcp_approvals",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "token_id",
            sa.Integer(),
            sa.ForeignKey("mcp_tokens.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("tool", sa.String(64), nullable=False),
        sa.Column("arguments", sa.JSON(), nullable=False),
        sa.Column("call_hash", sa.String(64), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "decided_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "alert_id",
            sa.Integer(),
            sa.ForeignKey("alerts.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_mcp_approvals_token_id", "mcp_approvals", ["token_id"])
    op.create_index("ix_mcp_approvals_call_hash", "mcp_approvals", ["call_hash"])
    op.create_index("ix_mcp_approvals_status", "mcp_approvals", ["status"])


def downgrade() -> None:
    op.drop_table("mcp_approvals")
    conn = op.get_bind()
    for name in TABLES:
        op.add_column(name, sa.Column("tools", sa.JSON(), nullable=True))
        t = _table(name)
        # Never wider: Ask first becomes not allowed, and the careful preset read only.
        rows = conn.execute(sa.select(t.c.id, t.c.modes).where(t.c.scope == "custom")).all()
        for row_id, modes in rows:
            tools = sorted(k for k, v in (modes or {}).items() if v == "allow")
            conn.execute(sa.update(t).where(t.c.id == row_id).values(tools=tools))
        conn.execute(sa.update(t).where(t.c.scope == "careful").values(scope="read"))
        op.drop_column(name, "modes")
