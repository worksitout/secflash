"""Archive and Trash: apps.archived_from (the status an archived app returns to), and
deleted_at / deleted_by on apps, projects and scans (the reports), plus apps.deleted_with (the
project or app whose deletion took this app along, so restoring that one brings it back), and
scans.label (a name a person gives a report).

Revision ID: 0058
Revises: 0057
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0058"
down_revision: str | None = "0057"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TRASHABLE = ("apps", "projects", "scans")


def upgrade() -> None:
    op.add_column("apps", sa.Column("archived_from", sa.String(length=16), nullable=True))
    op.add_column("apps", sa.Column("deleted_with", sa.String(length=24), nullable=True))
    op.add_column("scans", sa.Column("label", sa.String(length=120), nullable=True))
    for table in TRASHABLE:
        op.add_column(table, sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True))
        op.add_column(table, sa.Column("deleted_by", sa.Integer(), nullable=True))
        op.create_foreign_key(
            f"fk_{table}_deleted_by", table, "users", ["deleted_by"], ["id"], ondelete="SET NULL"
        )
        op.create_index(
            f"ix_{table}_deleted_at",
            table,
            ["deleted_at"],
            postgresql_where=sa.text("deleted_at IS NOT NULL"),
        )


def downgrade() -> None:
    for table in TRASHABLE:
        op.drop_index(f"ix_{table}_deleted_at", table_name=table)
        op.drop_constraint(f"fk_{table}_deleted_by", table, type_="foreignkey")
        op.drop_column(table, "deleted_by")
        op.drop_column(table, "deleted_at")
    op.drop_column("scans", "label")
    op.drop_column("apps", "deleted_with")
    op.drop_column("apps", "archived_from")
