"""Mute alerts per app: apps.alerts_muted (on/off), apps.alerts_muted_until (None: until turned off)
and apps.alerts_mute_down (App down and back up are muted too; off by default, so a muted app
still says when it goes down). Alerts of a muted app stay in the feed; channels don't get them.

Revision ID: 0036
Revises: 0035
Create Date: 2026-10-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0036"
down_revision: str | None = "0035"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "apps",
        sa.Column("alerts_muted", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "apps", sa.Column("alerts_muted_until", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "apps",
        sa.Column("alerts_mute_down", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("apps", "alerts_mute_down")
    op.drop_column("apps", "alerts_muted_until")
    op.drop_column("apps", "alerts_muted")
