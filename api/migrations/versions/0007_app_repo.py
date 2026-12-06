"""Apps can have a GitHub repo for code scans: repo, branch and the last commit scanned.

Revision ID: 0007
Revises: 0006
Create Date: 2026-10-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("repo", sa.String(length=201), nullable=True))
    op.add_column("apps", sa.Column("repo_branch", sa.String(length=255), nullable=True))
    op.add_column("apps", sa.Column("repo_last_sha", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("apps", "repo_last_sha")
    op.drop_column("apps", "repo_branch")
    op.drop_column("apps", "repo")
