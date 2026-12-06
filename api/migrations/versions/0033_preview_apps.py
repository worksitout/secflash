"""Preview apps: short-lived children of an app for a staging or PR preview address. apps.parent_id
(deleted with the parent), apps.expires_at, apps.created_by (who made a preview, so they may keep
it longer), and on the parent the host patterns its previews may use (preview_patterns, approval in
advance) and how many days a new preview lives (preview_days, 1 to 30). Also the app's custom
request header (custom_header_name and its encrypted value), sent only to the app's own origin.

Revision ID: 0033
Revises: 0032
Create Date: 2026-10-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0033"
down_revision: str | None = "0032"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "apps",
        sa.Column(
            "parent_id",
            sa.Integer(),
            sa.ForeignKey("apps.id", ondelete="CASCADE"),
            nullable=True,
        ),
    )
    op.create_index("ix_apps_parent_id", "apps", ["parent_id"])
    op.add_column("apps", sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "apps",
        sa.Column(
            "created_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "apps", sa.Column("preview_patterns", sa.JSON(), nullable=False, server_default="[]")
    )
    op.add_column(
        "apps", sa.Column("preview_days", sa.Integer(), nullable=False, server_default="7")
    )
    op.add_column("apps", sa.Column("custom_header_name", sa.String(128), nullable=True))
    op.add_column("apps", sa.Column("custom_header_value_enc", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("apps", "custom_header_value_enc")
    op.drop_column("apps", "custom_header_name")
    op.drop_column("apps", "preview_days")
    op.drop_column("apps", "preview_patterns")
    op.drop_column("apps", "created_by")
    op.drop_column("apps", "expires_at")
    op.drop_index("ix_apps_parent_id", table_name="apps")
    op.drop_column("apps", "parent_id")
