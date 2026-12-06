"""Luna removed (owner decision 2026-12-02): drops its texts table, deletes its settings and stored
keys (the OpenRouter key and the custom server's key) so no key is left behind, and its queued or
finished jobs. Reports keep their built-in summary and next steps. Going back makes the empty
table again; the deleted settings and keys don't come back.

Revision ID: 0088
Revises: 0087
Create Date: 2026-12-02
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0088"
down_revision: str | None = "0087"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    conn = op.get_bind()
    conn.execute(
        sa.text("DELETE FROM settings WHERE key = 'openrouter_api_key' OR key LIKE 'luna\\_%'")
    )
    conn.execute(sa.text("DELETE FROM jobs WHERE kind = 'luna'"))
    op.drop_index("ix_luna_texts_scan_id", table_name="luna_texts")
    op.drop_index("ix_luna_texts_app_id", table_name="luna_texts")
    op.drop_table("luna_texts")


def downgrade() -> None:
    op.create_table(
        "luna_texts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("key", sa.String(300), nullable=False),
        sa.Column(
            "app_id", sa.Integer(), sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "scan_id", sa.Integer(), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=True
        ),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("body", sa.JSON(), nullable=False),
        sa.Column("model", sa.String(200), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("input_hash", sa.String(64), nullable=False),
        sa.Column("tokens", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("kind", "key", name="uq_luna_texts_kind_key"),
    )
    op.create_index("ix_luna_texts_app_id", "luna_texts", ["app_id"])
    op.create_index("ix_luna_texts_scan_id", "luna_texts", ["scan_id"])
