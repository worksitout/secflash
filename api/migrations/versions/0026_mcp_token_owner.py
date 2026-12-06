"""MCP tokens belong to a person: mcp_tokens.created_by (the account that made it; the token can
never do more than that person may) and mcp_oauth_requests.user_id (who approved a sign-in, so the
token it turns into is theirs). Tokens from before this were made by an admin (only admins could),
so they go to the first admin. SET NULL when the account is removed; such a token stops working.

Revision ID: 0026
Revises: 0025
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0026"
down_revision: str | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "mcp_tokens",
        sa.Column(
            "created_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_mcp_tokens_created_by", "mcp_tokens", ["created_by"])
    op.add_column(
        "mcp_oauth_requests",
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=True,
        ),
    )
    op.execute(
        "UPDATE mcp_tokens SET created_by = "
        "(SELECT min(id) FROM users WHERE is_admin) WHERE created_by IS NULL"
    )


def downgrade() -> None:
    op.drop_column("mcp_oauth_requests", "user_id")
    op.drop_index("ix_mcp_tokens_created_by", "mcp_tokens")
    op.drop_column("mcp_tokens", "created_by")
