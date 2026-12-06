"""Who did what, and where people are logged in: events.user_id (the logged-in person, or the
person whose MCP token acted; SET NULL when the account is removed) and events.user_name (their
email at the time, so the log still says who after the account is gone); user_sessions.user_agent
(the browser, shown as browser and OS) and user_sessions.last_seen_at (updated as the session is
used, at most once a minute).

Revision ID: 0027
Revises: 0026
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "events",
        sa.Column(
            "user_id",
            sa.Integer(),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_events_user_id", "events", ["user_id"])
    op.add_column(
        "events", sa.Column("user_name", sa.String(320), nullable=False, server_default="")
    )
    op.add_column(
        "user_sessions",
        sa.Column("user_agent", sa.String(512), nullable=False, server_default=""),
    )
    op.add_column(
        "user_sessions", sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("user_sessions", "last_seen_at")
    op.drop_column("user_sessions", "user_agent")
    op.drop_column("events", "user_name")
    op.drop_index("ix_events_user_id", "events")
    op.drop_column("events", "user_id")
