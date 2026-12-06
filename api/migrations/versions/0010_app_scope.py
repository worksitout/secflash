"""Scan scope: per-app include/exclude path patterns (one per line, empty include = whole app).

Revision ID: 0010
Revises: 0009
Create Date: 2026-10-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("scope_include", sa.Text(), nullable=False, server_default=""))
    op.add_column("apps", sa.Column("scope_exclude", sa.Text(), nullable=False, server_default=""))
    # Drop the server defaults; the model owns the default from here on.
    op.alter_column("apps", "scope_include", server_default=None)
    op.alter_column("apps", "scope_exclude", server_default=None)


def downgrade() -> None:
    op.drop_column("apps", "scope_exclude")
    op.drop_column("apps", "scope_include")
