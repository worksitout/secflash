"""OAuth sign-in for MCP clients that can't send a fixed header (Claude app, claude.ai):
registered clients, pending sign-ins, and the refresh token on the token they get.

Revision ID: 0016
Revises: 0015
Create Date: 2026-10-14
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("mcp_tokens", sa.Column("oauth_client_id", sa.String(64), nullable=True))
    op.add_column("mcp_tokens", sa.Column("refresh_hash", sa.String(64), nullable=True))
    op.add_column(
        "mcp_tokens", sa.Column("refresh_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_index("ix_mcp_tokens_refresh_hash", "mcp_tokens", ["refresh_hash"], unique=True)
    op.create_table(
        "mcp_oauth_clients",
        sa.Column("client_id", sa.String(64), primary_key=True),
        sa.Column("info", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "mcp_oauth_requests",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("client_id", sa.String(64), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scope", sa.String(8), nullable=True),
        sa.Column("code_hash", sa.String(64), nullable=True),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_mcp_oauth_requests_code_hash", "mcp_oauth_requests", ["code_hash"], unique=True
    )


def downgrade() -> None:
    op.drop_table("mcp_oauth_requests")
    op.drop_table("mcp_oauth_clients")
    op.drop_index("ix_mcp_tokens_refresh_hash", table_name="mcp_tokens")
    op.drop_column("mcp_tokens", "refresh_expires_at")
    op.drop_column("mcp_tokens", "refresh_hash")
    op.drop_column("mcp_tokens", "oauth_client_id")
