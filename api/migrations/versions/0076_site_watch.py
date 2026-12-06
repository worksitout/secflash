"""Site content watch: site_watch (one row per app), site_watch_pages (the baseline of each watched
page), listed_hosts (the downloaded list of malware hosts), and the new alert kind site_hijack
switched on for installs that picked their alert kinds, like every new kind before ("none" stays
off; an install that never saved the list has every kind on already).

Revision ID: 0076
Revises: 0075
Create Date: 2026-11-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0076"
down_revision: str | None = "0075"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KIND = "site_hijack"


def upgrade() -> None:
    op.create_table(
        "site_watch",
        sa.Column("app_id", sa.Integer(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("state", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["app_id"], ["apps.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("app_id"),
    )
    op.create_table(
        "site_watch_pages",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("app_id", sa.Integer(), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("baseline", sa.JSON(), nullable=False),
        sa.Column("seen", sa.JSON(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["app_id"], ["apps.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("app_id", "url", name="uq_site_watch_pages_app_url"),
    )
    op.create_index("ix_site_watch_pages_app_id", "site_watch_pages", ["app_id"])
    op.create_table(
        "listed_hosts",
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.PrimaryKeyConstraint("host"),
    )
    conn = op.get_bind()
    raw = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'alerts_enabled'")).scalar()
    if raw and raw != "none":
        kinds = [k.strip() for k in raw.split(",") if k.strip()]
        if NEW_KIND not in kinds:
            conn.execute(
                sa.text("UPDATE settings SET value = :v WHERE key = 'alerts_enabled'"),
                {"v": ",".join([*kinds, NEW_KIND])},
            )


def downgrade() -> None:
    op.drop_table("listed_hosts")
    op.drop_index("ix_site_watch_pages_app_id", table_name="site_watch_pages")
    op.drop_table("site_watch_pages")
    op.drop_table("site_watch")
