"""Hosting changes: cloud_changes, one row per watched hosting setting (a firewall rule, a switch)
that differed between two checks of a provider.

Revision ID: 0055
Revises: 0054
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0055"
down_revision: str | None = "0054"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "cloud_changes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("old_value", sa.Text(), nullable=False),
        sa.Column("new_value", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_cloud_changes_provider", "cloud_changes", ["provider"])
    op.create_index("ix_cloud_changes_at", "cloud_changes", ["at"])


def downgrade() -> None:
    op.drop_index("ix_cloud_changes_at", table_name="cloud_changes")
    op.drop_index("ix_cloud_changes_provider", table_name="cloud_changes")
    op.drop_table("cloud_changes")
