"""Repeats of the same alert become one row: alerts.repeats counts how often it fired (1 for
every alert so far) and alerts.last_seen_at holds when it last did (empty until it repeats).

Revision ID: 0060
Revises: 0059
Create Date: 2026-11-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0060"
down_revision: str | None = "0059"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "alerts", sa.Column("repeats", sa.Integer(), nullable=False, server_default="1")
    )
    op.add_column(
        "alerts", sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("alerts", "last_seen_at")
    op.drop_column("alerts", "repeats")
