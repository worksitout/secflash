"""Sign in with the browser for the secflash command and the VS Code add-on: the device_logins
table (one row per sign-in, both codes hashed, 10 minutes). Going back drops it.

Revision ID: 0089
Revises: 0088
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0089"
down_revision: str | None = "0088"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "device_logins",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("device_hash", sa.String(length=64), nullable=False),
        sa.Column("user_code_hash", sa.String(length=64), nullable=False),
        sa.Column("client", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=60), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("interval", sa.Integer(), nullable=False),
        sa.Column("last_polled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True
        ),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "token_id",
            sa.Integer(),
            sa.ForeignKey("mcp_tokens.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.create_index("ix_device_logins_device_hash", "device_logins", ["device_hash"], unique=True)
    op.create_index(
        "ix_device_logins_user_code_hash", "device_logins", ["user_code_hash"], unique=True
    )


def downgrade() -> None:
    op.drop_index("ix_device_logins_user_code_hash", table_name="device_logins")
    op.drop_index("ix_device_logins_device_hash", table_name="device_logins")
    op.drop_table("device_logins")
