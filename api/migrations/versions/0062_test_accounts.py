"""The two test accounts of an app for the logged-in visit: app_test_accounts, one row per slot
("a", "b") with how it signs in and its secrets encrypted in secret_enc.

Revision ID: 0062
Revises: 0061
Create Date: 2026-11-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0062"
down_revision: str | None = "0061"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "app_test_accounts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "app_id", sa.Integer(), sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("slot", sa.String(1), nullable=False),
        sa.Column("method", sa.String(8), nullable=False, server_default="form"),
        sa.Column("login_url", sa.String(2048), nullable=True),
        sa.Column("username", sa.String(255), nullable=True),
        sa.Column("identifier", sa.String(255), nullable=True),
        sa.Column("user_selector", sa.String(300), nullable=True),
        sa.Column("pass_selector", sa.String(300), nullable=True),
        sa.Column("submit_selector", sa.String(300), nullable=True),
        sa.Column("api_origin", sa.String(2048), nullable=True),
        sa.Column("secret_enc", sa.Text(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("app_id", "slot", name="uq_app_test_accounts_slot"),
    )
    op.create_index("ix_app_test_accounts_app_id", "app_test_accounts", ["app_id"])


def downgrade() -> None:
    op.drop_index("ix_app_test_accounts_app_id", table_name="app_test_accounts")
    op.drop_table("app_test_accounts")
