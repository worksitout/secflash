"""Events outlive their app: events.app_id becomes ON DELETE SET NULL (it was CASCADE, so deleting
an app wiped its history from the log), and each event keeps the app's name (app_name), so the
log can still say which app it was: "deleted app (name)".

Revision ID: 0023
Revises: 0022
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023"
down_revision: str | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

FK = "events_app_id_fkey"


def upgrade() -> None:
    op.add_column(
        "events",
        sa.Column("app_name", sa.String(255), nullable=False, server_default=""),
    )
    op.execute("UPDATE events SET app_name = apps.name FROM apps WHERE apps.id = events.app_id")
    op.drop_constraint(FK, "events", type_="foreignkey")
    op.create_foreign_key(FK, "events", "apps", ["app_id"], ["id"], ondelete="SET NULL")


def downgrade() -> None:
    op.drop_constraint(FK, "events", type_="foreignkey")
    # Events of deleted apps have no app to point at any more; CASCADE would have removed them.
    op.execute("DELETE FROM events WHERE app_id IS NULL AND app_name <> ''")
    op.create_foreign_key(FK, "events", "apps", ["app_id"], ["id"], ondelete="CASCADE")
    op.drop_column("events", "app_name")
