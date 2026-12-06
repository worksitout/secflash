"""manual_fixed on findings: the issue was marked fixed by a person ("marked fixed by you"), not
seen gone by a scan. The next complete run of its check either confirms it (the flag clears) or
reopens it as "came back".

Revision ID: 0021
Revises: 0020
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("manual_fixed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("findings", "manual_fixed")
