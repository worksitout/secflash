"""Projects: a projects table, and every app in exactly one project.

Existing apps move into a first project called "My apps".

Revision ID: 0006
Revises: 0005
Create Date: 2026-10-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "projects",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )
    op.add_column("apps", sa.Column("project_id", sa.Integer(), nullable=True))
    op.execute("INSERT INTO projects (name, created_at) VALUES ('My apps', now())")
    op.execute("UPDATE apps SET project_id = (SELECT min(id) FROM projects)")
    op.alter_column("apps", "project_id", nullable=False)
    op.create_foreign_key(
        "apps_project_id_fkey", "apps", "projects", ["project_id"], ["id"], ondelete="RESTRICT"
    )
    op.create_index(op.f("ix_apps_project_id"), "apps", ["project_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_apps_project_id"), table_name="apps")
    op.drop_constraint("apps_project_id_fkey", "apps", type_="foreignkey")
    op.drop_column("apps", "project_id")
    op.drop_table("projects")
