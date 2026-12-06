"""Alert follow-ups: on alerts, when a message first went out (sent_at), who looked at it and how
(looked_at, looked_by, looked_via: the dashboard, the issue page or the confirm link of a
channel) and how often it was sent again (resends, resent_at); and issue_reminders, one row per
issue that got a "still open" reminder. Alerts from before this keep sent_at empty, so none of
them is sent again or reminded about.

Revision ID: 0077
Revises: 0076
Create Date: 2026-11-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0077"
down_revision: str | None = "0076"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("alerts", sa.Column("looked_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "alerts",
        sa.Column(
            "looked_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
    )
    op.add_column("alerts", sa.Column("looked_via", sa.String(length=16), nullable=True))
    op.add_column(
        "alerts", sa.Column("resends", sa.Integer(), nullable=False, server_default="0")
    )
    op.add_column("alerts", sa.Column("resent_at", sa.DateTime(timezone=True), nullable=True))
    op.create_table(
        "issue_reminders",
        sa.Column(
            "finding_id",
            sa.Integer(),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("issue_reminders")
    for column in ("resent_at", "resends", "looked_via", "looked_by", "looked_at", "sent_at"):
        op.drop_column("alerts", column)
