"""Machine health on servers: servers.health (the newest reading, as JSON) and servers.health_at.

Revision ID: 0037
Revises: 0036
Create Date: 2026-11-05
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0037"
down_revision: str | None = "0036"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "servers", sa.Column("health", sa.JSON(), nullable=False, server_default=sa.text("'{}'"))
    )
    op.add_column("servers", sa.Column("health_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("servers", "health_at")
    op.drop_column("servers", "health")
