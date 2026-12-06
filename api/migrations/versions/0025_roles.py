"""Roles (Admin and Member): who started each scan (scans.started_by, so a member can cancel and
retry their own scans) and the role an invite gives (invites.is_admin). users.is_admin already
holds the role.

Revision ID: 0025
Revises: 0024
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0025"
down_revision: str | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column(
            "started_by",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "invites",
        sa.Column("is_admin", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("invites", "is_admin")
    op.drop_column("scans", "started_by")
