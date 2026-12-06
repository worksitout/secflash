"""apps.issues_repo: the GitHub repo an app's issues are opened in, when it isn't the app's own
linked repo (an app whose code is a zip or sits on another host, or a team that keeps security
issues in one private repo). Empty: the linked GitHub repo, as before.

Revision ID: 0069
Revises: 0067
Create Date: 2026-11-16
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0069"
down_revision: str | None = "0073"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("issues_repo", sa.String(length=201), nullable=True))


def downgrade() -> None:
    op.drop_column("apps", "issues_repo")
