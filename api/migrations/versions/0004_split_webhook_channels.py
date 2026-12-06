"""Split the one webhook setting into separate ntfy, Telegram and JSON webhook channels.

Before, webhook_url plus webhook_kind (json, ntfy or telegram) allowed one channel. Now each
has its own setting (ntfy_url, telegram_url, webhook_url), so several can be on at once.
Values are moved as stored (still encrypted). webhook_kind is dropped.

Revision ID: 0004
Revises: 0003
Create Date: 2026-10-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KEY = {"ntfy": "ntfy_url", "telegram": "telegram_url"}


def _copy(conn: sa.Connection, src: str, dst: str) -> None:
    conn.execute(
        sa.text(
            "INSERT INTO settings (key, value, is_secret, updated_at) "
            "SELECT :dst, value, is_secret, now() FROM settings WHERE key = :src "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()"
        ),
        {"src": src, "dst": dst},
    )
    conn.execute(sa.text("DELETE FROM settings WHERE key = :src"), {"src": src})


def upgrade() -> None:
    conn = op.get_bind()
    kind = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'webhook_kind'")).scalar()
    target = NEW_KEY.get(kind or "")
    if target:
        _copy(conn, "webhook_url", target)
    conn.execute(sa.text("DELETE FROM settings WHERE key = 'webhook_kind'"))


def downgrade() -> None:
    # One slot again: the plain webhook wins, then ntfy, then Telegram.
    conn = op.get_bind()
    has = conn.execute(sa.text("SELECT 1 FROM settings WHERE key = 'webhook_url'")).scalar()
    for kind, key in NEW_KEY.items():
        exists = conn.execute(sa.text("SELECT 1 FROM settings WHERE key = :k"), {"k": key})
        if exists.scalar() and not has:
            _copy(conn, key, "webhook_url")
            conn.execute(
                sa.text(
                    "INSERT INTO settings (key, value, is_secret, updated_at) "
                    "VALUES ('webhook_kind', :v, false, now())"
                ),
                {"v": kind},
            )
            has = True
        conn.execute(sa.text("DELETE FROM settings WHERE key = :k"), {"k": key})
