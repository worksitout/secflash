"""alerts.finding_ids: every issue an alert is about (a grouped alert has several), so a PagerDuty
incident can be resolved once all of them are closed. Old alerts get their one issue.

Revision ID: 0050
Revises: 0049
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0050"
down_revision: str | None = "0049"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "alerts", sa.Column("finding_ids", sa.JSON(), server_default="[]", nullable=False)
    )
    op.execute(
        "UPDATE alerts SET finding_ids = json_build_array(finding_id) WHERE finding_id IS NOT NULL"
    )


def downgrade() -> None:
    op.drop_column("alerts", "finding_ids")
