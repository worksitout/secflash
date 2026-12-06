"""apps.repo_host: where the app's linked repo lives (github, gitlab or bitbucket). Every app
linked before this is on GitHub.

Revision ID: 0072
Revises: 0069
Create Date: 2026-11-16
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0072"
down_revision: str | None = "0069"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "apps",
        sa.Column("repo_host", sa.String(length=16), nullable=False, server_default="github"),
    )


def downgrade() -> None:
    op.drop_column("apps", "repo_host")
