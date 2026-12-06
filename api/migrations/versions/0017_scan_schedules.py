"""Scan schedules: apps default to weekly instead of nightly (0 turns scheduled scans off),
servers get their own audit schedule, and apps keep their scores after each scan so a drop can
alert. Turns the new alert kinds on where the alert list was already saved.

Revision ID: 0017
Revises: 0016
Create Date: 2026-10-14
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KINDS = ["issue_worse", "score_dropped", "server_new_issue"]


def upgrade() -> None:
    # 24 hours was the old default nobody picked on purpose; weekly is the new one.
    op.execute("UPDATE apps SET schedule_hours = 168 WHERE schedule_hours = 24")
    op.add_column("apps", sa.Column("score_snapshot", sa.JSON(), nullable=True))
    op.add_column(
        "servers",
        sa.Column("schedule_hours", sa.Integer(), nullable=False, server_default="168"),
    )
    conn = op.get_bind()
    raw = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'alerts_enabled'")).scalar()
    if raw and raw != "none":
        kinds = [k for k in raw.split(",") if k.strip()]
        kinds += [k for k in NEW_KINDS if k not in kinds]
        conn.execute(
            sa.text("UPDATE settings SET value = :v WHERE key = 'alerts_enabled'"),
            {"v": ",".join(kinds)},
        )


def downgrade() -> None:
    op.drop_column("servers", "schedule_hours")
    op.drop_column("apps", "score_snapshot")
