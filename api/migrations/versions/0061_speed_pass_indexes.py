"""Two indexes the speed pass measured: findings by (app_id, status) for the open counts every page
shows, and check_results by (app_id, source, id) for "the newest result of this check for this app".

Revision ID: 0061
Revises: 0060
Create Date: 2026-11-11
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0061"
down_revision: str | None = "0060"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index("ix_findings_app_status", "findings", ["app_id", "status"])
    op.create_index("ix_check_results_app_source_id", "check_results", ["app_id", "source", "id"])


def downgrade() -> None:
    op.drop_index("ix_check_results_app_source_id", table_name="check_results")
    op.drop_index("ix_findings_app_status", table_name="findings")
