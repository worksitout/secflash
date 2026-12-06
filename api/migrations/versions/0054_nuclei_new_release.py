"""apps.nuclei_new_release: the nuclei-templates release whose new templates last ran on the app, so
each release's new templates run once per app and a timer never repeats them.

Revision ID: 0054
Revises: 0053
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0054"
down_revision: str | None = "0053"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("nuclei_new_release", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("apps", "nuclei_new_release")
