"""The MCP danger zone: mcp_tokens.danger (the switches an admin turned on for a token) and who
approved an app and how (apps.approved_via, approved_by, approved_token_id, approved_at). Apps
added over MCP that are past pending were approved in the dashboard (nothing else could until
now), so they are marked that way; previews stay unmarked (a pattern may have let them in).

Revision ID: 0063
Revises: 0062
Create Date: 2026-11-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0063"
down_revision: str | None = "0062"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "mcp_tokens", sa.Column("danger", sa.JSON(), nullable=False, server_default="[]")
    )
    op.add_column("apps", sa.Column("approved_via", sa.String(16), nullable=True))
    op.add_column(
        "apps",
        sa.Column(
            "approved_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
    )
    op.add_column("apps", sa.Column("approved_token_id", sa.Integer(), nullable=True))
    op.add_column("apps", sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True))
    op.execute(
        "UPDATE apps SET approved_via = 'dashboard' "
        "WHERE added_via = 'mcp' AND status <> 'pending' AND parent_id IS NULL"
    )


def downgrade() -> None:
    op.drop_column("apps", "approved_at")
    op.drop_column("apps", "approved_token_id")
    op.drop_column("apps", "approved_by")
    op.drop_column("apps", "approved_via")
    op.drop_column("mcp_tokens", "danger")
