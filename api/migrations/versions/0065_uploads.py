"""Uploaded files to scan: the uploads table (who, when, size, kind, sha256, state, which scan)
and apps.upload_kind, the kind of the newest file uploaded for an app.

Revision ID: 0065
Revises: 0064
Create Date: 2026-11-11
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0065"
down_revision: str | None = "0064"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("upload_kind", sa.String(16), nullable=True))
    op.create_table(
        "uploads",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "app_id", sa.Integer(), sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column(
            "scan_id", sa.Integer(), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("filename", sa.String(255), nullable=False, server_default=""),
        sa.Column("stored_name", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False, server_default="stored"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("stored_name", name="uq_uploads_stored_name"),
    )
    op.create_index("ix_uploads_app_id", "uploads", ["app_id"])
    op.create_index("ix_uploads_scan_id", "uploads", ["scan_id"])
    op.create_index("ix_uploads_state", "uploads", ["state"])


def downgrade() -> None:
    op.drop_index("ix_uploads_state", table_name="uploads")
    op.drop_index("ix_uploads_scan_id", table_name="uploads")
    op.drop_index("ix_uploads_app_id", table_name="uploads")
    op.drop_table("uploads")
    op.drop_column("apps", "upload_kind")
