"""Three alert kinds that came with the updates and backup watch: server_updates (automatic
security updates turned off or stopped, updates or a reboot left waiting), backup_stale (the last
good backup too old or its record gone) and image_update (a newer container image Diun reported).
Installs that picked their alert kinds get them on, like every new kind before; "none" (all off)
stays off, and an install that never saved the list has every kind on already. Going back leaves
the list alone: an older version ignores kinds it doesn't know.

Revision ID: 0075
Revises: 0074
Create Date: 2026-11-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0075"
down_revision: str | None = "0074"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KINDS = ("server_updates", "backup_stale", "image_update")


def upgrade() -> None:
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
    pass
