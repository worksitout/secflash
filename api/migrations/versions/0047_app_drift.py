"""Hourly drift checks: app_drift (what the last look at an app saw), app_changes (one row per
change it noticed) and apps.drift_checks (the per-app switch, on unless turned off).

Revision ID: 0047
Revises: 0046
Create Date: 2026-11-09
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0047"
down_revision: str | None = "0046"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "apps",
        sa.Column("drift_checks", sa.Boolean(), server_default=sa.true(), nullable=False),
    )
    op.create_table(
        "app_drift",
        sa.Column("app_id", sa.Integer(), nullable=False),
        sa.Column("state", sa.JSON(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("unread", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["app_id"], ["apps.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("app_id"),
    )
    op.create_table(
        "app_changes",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("app_id", sa.Integer(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("part", sa.String(length=16), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("old_value", sa.Text(), nullable=False),
        sa.Column("new_value", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["app_id"], ["apps.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_app_changes_app_id", "app_changes", ["app_id"])
    op.create_index("ix_app_changes_at", "app_changes", ["at"])


def downgrade() -> None:
    op.drop_index("ix_app_changes_at", table_name="app_changes")
    op.drop_index("ix_app_changes_app_id", table_name="app_changes")
    op.drop_table("app_changes")
    op.drop_table("app_drift")
    op.drop_column("apps", "drift_checks")
