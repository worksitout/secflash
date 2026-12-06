"""Per-app config for the owner switch, ZAP and the load test: owns, verify_token, verified_via,
openapi_path, a test account (password encrypted), and load-test caps.

Revision ID: 0009
Revises: 0008
Create Date: 2026-10-08
"""

import secrets
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("owns", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("apps", sa.Column("verify_token", sa.String(length=64), nullable=False, server_default=""))
    op.add_column("apps", sa.Column("verified_via", sa.String(length=8), nullable=True))
    op.add_column("apps", sa.Column("openapi_path", sa.String(length=2048), nullable=True))
    op.add_column("apps", sa.Column("test_login_url", sa.String(length=2048), nullable=True))
    op.add_column("apps", sa.Column("test_login_user", sa.String(length=255), nullable=True))
    op.add_column("apps", sa.Column("test_login_pass_enc", sa.String(length=512), nullable=True))
    op.add_column("apps", sa.Column("test_login_type", sa.String(length=8), nullable=False, server_default="form"))
    op.add_column("apps", sa.Column("load_max_users", sa.Integer(), nullable=False, server_default="100"))
    op.add_column("apps", sa.Column("load_seconds", sa.Integer(), nullable=False, server_default="60"))

    # Give each existing app a verification token.
    conn = op.get_bind()
    for (app_id,) in conn.execute(sa.text("SELECT id FROM apps")).all():
        conn.execute(
            sa.text("UPDATE apps SET verify_token = :t WHERE id = :id"),
            {"t": secrets.token_urlsafe(24), "id": app_id},
        )

    # Drop the server defaults for the nullable/behavioural ones; the model sets them going forward.
    for col in ("owns", "verify_token", "test_login_type", "load_max_users", "load_seconds"):
        op.alter_column("apps", col, server_default=None)


def downgrade() -> None:
    for col in (
        "load_seconds",
        "load_max_users",
        "test_login_type",
        "test_login_pass_enc",
        "test_login_user",
        "test_login_url",
        "openapi_path",
        "verified_via",
        "verify_token",
        "owns",
    ):
        op.drop_column("apps", col)
