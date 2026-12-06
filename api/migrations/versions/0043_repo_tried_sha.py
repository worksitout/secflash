"""apps.repo_tried_sha: the last commit a code scan was started for. repo_last_sha only moves when a
scan finishes, so without this a failed or cancelled commit scan started again on every poll.

Revision ID: 0043
Revises: 0042
Create Date: 2026-11-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0043"
down_revision: str | None = "0042"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("repo_tried_sha", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("apps", "repo_tried_sha")
