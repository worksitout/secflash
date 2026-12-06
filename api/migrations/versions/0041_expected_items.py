"""Mark as expected: expected_items holds marked server audit and Cloud results by what they are,
since those are JSON lists rebuilt on each run. Issues use findings.status, which needs no change.

Revision ID: 0041
Revises: 0040
Create Date: 2026-11-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0041"
down_revision: str | None = "0040"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "expected_items",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("fingerprint", sa.String(64), nullable=False, unique=True),
        sa.Column("scope", sa.String(64), nullable=False),
        sa.Column("check_id", sa.String(128), nullable=False),
        sa.Column("location", sa.String(2048), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(op.f("ix_expected_items_scope"), "expected_items", ["scope"])


def downgrade() -> None:
    op.drop_index(op.f("ix_expected_items_scope"), table_name="expected_items")
    op.drop_table("expected_items")
