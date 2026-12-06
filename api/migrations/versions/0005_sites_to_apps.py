"""Sites become apps: tables, columns, indexes and the stored words that said "site".

sites -> apps, site_pages -> app_pages, every site_id -> app_id (with its index and foreign key
names), and stored values: alert kinds (site_down/site_up), event kinds (site_added, ...), the
alerts_enabled setting, and queued jobs whose payload points at a site. Data is kept as is.

Revision ID: 0005
Revises: 0004
Create Date: 2026-10-08
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Tables with a site_id column; {} is "site" or "app".
LINKED = ["events", "scans", "{}_pages", "check_results", "findings", "speed_runs", "alerts"]


def _rename(old: str, new: str) -> None:
    """Rename every site word in tables, columns, indexes and foreign keys (old -> new)."""
    o, n = old, new  # "site" / "app"
    op.execute(f"ALTER TABLE {o}s RENAME TO {n}s")
    op.execute(f"ALTER TABLE {o}_pages RENAME TO {n}_pages")
    op.execute(f"ALTER INDEX ix_{o}s_host RENAME TO ix_{n}s_host")
    op.execute(f"ALTER TABLE {n}s RENAME CONSTRAINT {o}s_pkey TO {n}s_pkey")
    op.execute(f"ALTER TABLE {n}_pages RENAME CONSTRAINT {o}_pages_pkey TO {n}_pages_pkey")
    for t in LINKED:
        before, after = t.format(o), t.format(n)  # the table is already called `after`
        op.execute(f"ALTER TABLE {after} RENAME COLUMN {o}_id TO {n}_id")
        op.execute(f"ALTER INDEX ix_{before}_{o}_id RENAME TO ix_{after}_{n}_id")
        op.execute(
            f"ALTER TABLE {after} RENAME CONSTRAINT {before}_{o}_id_fkey TO {after}_{n}_id_fkey"
        )


def _values(old: str, new: str) -> None:
    op.execute(f"UPDATE alerts SET kind = replace(kind, '{old}_', '{new}_') WHERE kind LIKE '{old}\\_%'")
    op.execute(f"UPDATE events SET kind = replace(kind, '{old}_', '{new}_') WHERE kind LIKE '{old}\\_%'")
    op.execute(
        f"UPDATE settings SET value = replace(replace(value, '{old}_down', '{new}_down'), "
        f"'{old}_up', '{new}_up') WHERE key = 'alerts_enabled'"
    )
    op.execute(
        f"UPDATE jobs SET payload = ((payload::jsonb - '{old}_id') "
        f"|| jsonb_build_object('{new}_id', payload::jsonb -> '{old}_id'))::json "
        f"WHERE (payload::jsonb) ? '{old}_id'"
    )


def upgrade() -> None:
    _rename("site", "app")
    _values("site", "app")


def downgrade() -> None:
    _values("app", "site")
    _rename("app", "site")
