"""package_latest.license: the licence npm or PyPI lists for a package's newest version, read by the
same daily request as the version (worker.jobs.threats.latest). Fills in for lockfiles that name
no licence (pnpm, Yarn, Python).

Revision ID: 0053
Revises: 0052
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0053"
down_revision: str | None = "0052"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "package_latest",
        sa.Column("license", sa.String(length=255), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_column("package_latest", "license")
