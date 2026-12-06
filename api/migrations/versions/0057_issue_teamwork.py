"""Working issues together: an assignee, a snooze date and reason on findings, short notes on
issues (finding_notes), a person on an alert (alerts.user_id: shown to that person only, never
sent out) and an optional display name on users, so people are named without their email.

Revision ID: 0057
Revises: 0056
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0057"
down_revision: str | None = "0056"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("name", sa.String(length=60), nullable=True))
    op.add_column("findings", sa.Column("assignee_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_findings_assignee_id", "findings", "users", ["assignee_id"], ["id"], ondelete="SET NULL"
    )
    op.create_index("ix_findings_assignee_id", "findings", ["assignee_id"])
    op.add_column("findings", sa.Column("snoozed_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "findings", sa.Column("snooze_reason", sa.Text(), nullable=False, server_default="")
    )
    op.create_table(
        "finding_notes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "finding_id",
            sa.Integer(),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_finding_notes_finding_id", "finding_notes", ["finding_id"])
    op.add_column("alerts", sa.Column("user_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_alerts_user_id", "alerts", "users", ["user_id"], ["id"], ondelete="CASCADE"
    )
    op.create_index("ix_alerts_user_id", "alerts", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_alerts_user_id", table_name="alerts")
    op.drop_constraint("fk_alerts_user_id", "alerts", type_="foreignkey")
    op.drop_column("alerts", "user_id")
    op.drop_index("ix_finding_notes_finding_id", table_name="finding_notes")
    op.drop_table("finding_notes")
    op.drop_column("findings", "snooze_reason")
    op.drop_column("findings", "snoozed_until")
    op.drop_index("ix_findings_assignee_id", table_name="findings")
    op.drop_constraint("fk_findings_assignee_id", "findings", type_="foreignkey")
    op.drop_column("findings", "assignee_id")
    op.drop_column("users", "name")
