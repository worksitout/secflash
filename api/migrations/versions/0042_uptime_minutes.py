"""User-set timers: uptime_minutes on apps and servers, the minutes between Gatus checks. NULL keeps
the built-in timing (5 minutes with a domain, else 1), so nothing changes until someone picks one.
The other timers live in the settings table and need no change.

Revision ID: 0042
Revises: 0041
Create Date: 2026-11-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0042"
down_revision: str | None = "0041"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("uptime_minutes", sa.Integer(), nullable=True))
    op.add_column("servers", sa.Column("uptime_minutes", sa.Integer(), nullable=True))


def downgrade() -> None:
    op.drop_column("servers", "uptime_minutes")
    op.drop_column("apps", "uptime_minutes")
