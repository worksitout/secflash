"""MCP per-tool permissions: a token's scope can now be "custom" with the ticked tools in a new
`tools` column (the OAuth sign-in request keeps the pick until the token is made). Existing
tokens keep their scope: "read" still means every read tool and "full" every tool.

Revision ID: 0020
Revises: 0019
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("mcp_tokens", sa.Column("tools", sa.JSON(), nullable=True))
    op.add_column("mcp_oauth_requests", sa.Column("tools", sa.JSON(), nullable=True))


def downgrade() -> None:
    # A custom token can't be expressed without its list: fall back to read-only, never wider.
    op.execute("UPDATE mcp_tokens SET scope = 'read' WHERE scope = 'custom'")
    op.drop_column("mcp_oauth_requests", "tools")
    op.drop_column("mcp_tokens", "tools")
