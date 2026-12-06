"""Drop the dead "I own this app" ownership gate columns: owns, verify_token, verified_via.
The gate was removed (attack-style checks now carry a warning instead); these columns are unused.

Revision ID: 0011
Revises: 0010
Create Date: 2026-10-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_column("apps", "verified_via")
    op.drop_column("apps", "verify_token")
    op.drop_column("apps", "owns")


def downgrade() -> None:
    op.add_column("apps", sa.Column("owns", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column(
        "apps", sa.Column("verify_token", sa.String(length=64), nullable=False, server_default="")
    )
    op.add_column("apps", sa.Column("verified_via", sa.String(length=8), nullable=True))
    op.alter_column("apps", "owns", server_default=None)
    op.alter_column("apps", "verify_token", server_default=None)
