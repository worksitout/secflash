"""Server protections: server_protections holds the last Verify of each protection and harden step
(core.protections) per server: status (on, off, unknown, not_applicable), a plain detail, the
evidence the check saw, when it was verified, and whether a Verify job is queued or running.

Revision ID: 0035
Revises: 0034
Create Date: 2026-10-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0035"
down_revision: str | None = "0034"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "server_protections",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "server_id",
            sa.Integer(),
            sa.ForeignKey("servers.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("protection_id", sa.String(40), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("evidence", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verify_state", sa.String(16), nullable=False, server_default="idle"),
        sa.Column("verify_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("server_id", "protection_id", name="uq_server_protections_item"),
    )
    op.create_index("ix_server_protections_server_id", "server_protections", ["server_id"])


def downgrade() -> None:
    op.drop_index("ix_server_protections_server_id", "server_protections")
    op.drop_table("server_protections")
