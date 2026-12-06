"""apps.url and apps.host may be NULL: a repo-only app has a GitHub repo and no website. The
unique index on url stays: Postgres lets any number of rows hold NULL in a unique column.

Revision ID: 0045
Revises: 0044
Create Date: 2026-11-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0045"
down_revision: str | None = "0044"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("apps", "url", existing_type=sa.String(length=2048), nullable=True)
    op.alter_column("apps", "host", existing_type=sa.String(length=255), nullable=True)


def downgrade() -> None:
    # Repo-only apps have no address to keep: they go (with their issues and reports) first.
    op.execute("DELETE FROM apps WHERE url IS NULL OR host IS NULL")
    op.alter_column("apps", "host", existing_type=sa.String(length=255), nullable=False)
    op.alter_column("apps", "url", existing_type=sa.String(length=2048), nullable=False)
