"""Repo scan scope: per-app include/exclude path globs for code scans (one per line, empty
include = the whole repo). Existing apps get the default excludes (dependencies, build output,
tests and fixtures), the same as new apps.

Revision ID: 0018
Revises: 0017
Create Date: 2026-10-14
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

DEFAULT_EXCLUDE = "node_modules\nvendor\ndist\nbuild\ntest\ntests\n__tests__\nfixtures\ntestdata"


def upgrade() -> None:
    op.add_column("apps", sa.Column("repo_include", sa.Text(), nullable=False, server_default=""))
    op.add_column(
        "apps",
        sa.Column("repo_exclude", sa.Text(), nullable=False, server_default=DEFAULT_EXCLUDE),
    )
    # Drop the server defaults; the model owns the default from here on.
    op.alter_column("apps", "repo_include", server_default=None)
    op.alter_column("apps", "repo_exclude", server_default=None)


def downgrade() -> None:
    op.drop_column("apps", "repo_exclude")
    op.drop_column("apps", "repo_include")
