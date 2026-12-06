"""Alerts get a link: the dashboard page the message points to, as a path ("/monitoring/threats"),
for alerts that are not about one issue. Empty on older alerts, which keep linking to their issue
or to the Alerts page.

Revision ID: 0080
Revises: 0079
Create Date: 2026-11-25
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0080"
down_revision: str | None = "0079"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("link", sa.String(length=255), nullable=True))


def downgrade() -> None:
    op.drop_column("alerts", "link")
