"""Heartbeats: jobs with no web address ping SecFlash, and a missed ping is an alert. The
heartbeats table, plus two alert kinds, heartbeat_missed and heartbeat_back. Installs that picked
their alert kinds get both on, like every new kind before; "none" (all off) stays off. Going back
drops the table and leaves the kind list alone: an older version ignores kinds it doesn't know.

Revision ID: 0086
Revises: 0085
Create Date: 2026-11-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0086"
down_revision: str | None = "0085"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KINDS = ("heartbeat_missed", "heartbeat_back")


def upgrade() -> None:
    op.create_table(
        "heartbeats",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "project_id",
            sa.Integer(),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "app_id", sa.Integer(), sa.ForeignKey("apps.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column(
            "server_id",
            sa.Integer(),
            sa.ForeignKey("servers.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("every_minutes", sa.Integer(), nullable=False),
        sa.Column("grace_minutes", sa.Integer(), nullable=False),
        sa.Column("paused", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_ping_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_start_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_fail_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_duration_s", sa.Float(), nullable=True),
        sa.Column("pings", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("down_since", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_heartbeats_project_id", "heartbeats", ["project_id"])
    op.create_index("ix_heartbeats_token_hash", "heartbeats", ["token_hash"], unique=True)

    conn = op.get_bind()
    raw = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'alerts_enabled'")).scalar()
    if not raw or raw == "none":
        return
    kinds = [k.strip() for k in raw.split(",") if k.strip()]
    kinds += [k for k in NEW_KINDS if k not in kinds]
    conn.execute(
        sa.text("UPDATE settings SET value = :v WHERE key = 'alerts_enabled'"),
        {"v": ",".join(kinds)},
    )


def downgrade() -> None:
    op.drop_index("ix_heartbeats_token_hash", table_name="heartbeats")
    op.drop_index("ix_heartbeats_project_id", table_name="heartbeats")
    op.drop_table("heartbeats")
