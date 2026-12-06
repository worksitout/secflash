"""package_latest.licences: the licence a registry lists per version, for the versions the apps use
(worker.jobs.threats.latest). The code scan's licence check reads the exact version's licence from
it, never the newest version's. Rows stored before start with what is known: the newest version's.

Revision ID: 0074
Revises: 0072
Create Date: 2026-11-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0074"
down_revision: str | None = "0072"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "package_latest",
        sa.Column("licences", sa.JSON(), nullable=False, server_default="{}"),
    )
    op.execute(
        "UPDATE package_latest SET licences = json_build_object(latest, license) "
        "WHERE latest <> '' AND license <> ''"
    )


def downgrade() -> None:
    op.drop_column("package_latest", "licences")
