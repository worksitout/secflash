"""Pinned apps: the app_pins table, one row per person and app they pinned to the top of
their app lists.

Revision ID: 0066
Revises: 0065
Create Date: 2026-11-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0066"
down_revision: str | None = "0065"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "app_pins",
        sa.Column(
            "user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "app_id", sa.Integer(), sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("user_id", "app_id", name="pk_app_pins"),
    )
    op.create_index("ix_app_pins_app_id", "app_pins", ["app_id"])


def downgrade() -> None:
    op.drop_index("ix_app_pins_app_id", table_name="app_pins")
    op.drop_table("app_pins")
