"""package_health: OpenSSF Scorecard's score for the repo behind each app package, filled by the
daily package health lookup while an admin has it on (Settings, Advanced).

Revision ID: 0081
Revises: 0080
Create Date: 2026-11-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0081"
down_revision: str | None = "0080"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "package_health",
        sa.Column("ecosystem", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=255), primary_key=True),
        sa.Column("repo", sa.String(length=255), nullable=False, server_default=""),
        sa.Column("repo_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False, server_default=""),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("checks", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("scored_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("package_health")
