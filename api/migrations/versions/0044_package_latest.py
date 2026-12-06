"""package_latest: the newest public version of each app package name, from npm and PyPI, read at
most daily by worker.jobs.threats.latest and shown on the Inventory page.

Revision ID: 0044
Revises: 0043
Create Date: 2026-11-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0044"
down_revision: str | None = "0043"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "package_latest",
        sa.Column("ecosystem", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=255), primary_key=True),
        sa.Column("latest", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("package_latest")
