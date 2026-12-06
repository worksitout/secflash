"""Domain verification is gone (owner decision 2026-11-18): drops what migration 0046 added to
apps (the token, how and when it was found, the newest check, its failure text and the failures in
a row), the settings that belonged to it (the switch and the re-check timer), the
domain_unverified alert kind from the picked kinds, and re-check jobs still waiting in the queue.
Alerts and events already written stay as history. Going back adds the columns again, empty.

Revision ID: 0078
Revises: 0077
Create Date: 2026-11-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0078"
down_revision: str | None = "0077"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD_KIND = "domain_unverified"
OLD_SETTINGS = ("domain_verification_required", "schedule_domain_recheck_minutes")
COLUMNS = (
    "domain_failures",
    "domain_error",
    "domain_checked_at",
    "domain_verified_at",
    "domain_method",
    "domain_token",
)


def upgrade() -> None:
    for column in COLUMNS:
        op.drop_column("apps", column)
    conn = op.get_bind()
    for key in OLD_SETTINGS:
        conn.execute(sa.text("DELETE FROM settings WHERE key = :k"), {"k": key})
    conn.execute(
        sa.text("DELETE FROM jobs WHERE kind = 'domain_recheck' AND status = 'queued'")
    )
    raw = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'alerts_enabled'")).scalar()
    if raw and raw != "none":
        kinds = [k.strip() for k in raw.split(",") if k.strip() and k.strip() != OLD_KIND]
        conn.execute(
            sa.text("UPDATE settings SET value = :v WHERE key = 'alerts_enabled'"),
            {"v": ",".join(kinds) if kinds else "none"},
        )


def downgrade() -> None:
    op.add_column("apps", sa.Column("domain_token", sa.String(length=64), nullable=True))
    op.add_column("apps", sa.Column("domain_method", sa.String(length=8), nullable=True))
    op.add_column(
        "apps", sa.Column("domain_verified_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "apps", sa.Column("domain_checked_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "apps", sa.Column("domain_error", sa.Text(), server_default="", nullable=False)
    )
    op.add_column(
        "apps", sa.Column("domain_failures", sa.Integer(), server_default="0", nullable=False)
    )
