"""invites.created_by may be empty: the hosted version's management API makes the first admin's
invite link before anyone has an account.

Revision ID: 0051
Revises: 0050
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0051"
down_revision: str | None = "0050"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("invites", "created_by", existing_type=sa.Integer(), nullable=True)


def downgrade() -> None:
    op.execute("DELETE FROM invites WHERE created_by IS NULL")
    op.alter_column("invites", "created_by", existing_type=sa.Integer(), nullable=False)
