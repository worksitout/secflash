"""Per-channel alert rules: channel_rules (which apps, kinds and severities each alert channel
gets, quiet hours and a rate limit; no row is the old behaviour), alert_holds (alerts a channel
held back to send later as one bundle) and alerts.severity (for a channel's severity floor).
Numbered 0029 with 0028 left free for another branch; chained to 0027.

Revision ID: 0029
Revises: 0027
Create Date: 2026-10-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0029"
down_revision: str | None = "0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("alerts", sa.Column("severity", sa.String(16), nullable=True))
    op.create_table(
        "channel_rules",
        sa.Column("channel", sa.String(16), primary_key=True),
        sa.Column("all_apps", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("app_ids", sa.JSON(), nullable=False, server_default="[]"),
        sa.Column("kinds", sa.JSON(), nullable=True),
        sa.Column("min_severity", sa.String(16), nullable=True),
        sa.Column("quiet_start", sa.String(5), nullable=True),
        sa.Column("quiet_end", sa.String(5), nullable=True),
        sa.Column("quiet_tz", sa.String(64), nullable=True),
        sa.Column("rate_minutes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
    )
    op.create_table(
        "alert_holds",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("channel", sa.String(16), nullable=False),
        sa.Column(
            "alert_id",
            sa.Integer(),
            sa.ForeignKey("alerts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("reason", sa.String(8), nullable=False),
        sa.Column(
            "held_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("release_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alert_holds_channel", "alert_holds", ["channel"])
    op.create_index("ix_alert_holds_alert_id", "alert_holds", ["alert_id"])


def downgrade() -> None:
    op.drop_index("ix_alert_holds_alert_id", "alert_holds")
    op.drop_index("ix_alert_holds_channel", "alert_holds")
    op.drop_table("alert_holds")
    op.drop_table("channel_rules")
    op.drop_column("alerts", "severity")
