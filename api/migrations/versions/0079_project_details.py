"""Projects get a description and a colour (one of six names; existing projects are spread over
them by id), and each person can pin one project: users.pinned_project_id, the project the
dashboard opens on for them. A project deleted for good clears the pin.

Revision ID: 0079
Revises: 0078
Create Date: 2026-11-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0079"
down_revision: str | None = "0078"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# The same order as app.schemas.projects.COLORS.
COLORS = ("blue", "orange", "green", "amber", "pink", "violet")


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("description", sa.String(length=300), nullable=False, server_default=""),
    )
    op.add_column(
        "projects",
        sa.Column("color", sa.String(length=16), nullable=False, server_default=COLORS[0]),
    )
    projects = sa.table("projects", sa.column("id", sa.Integer), sa.column("color", sa.String))
    spread = sa.case(*((projects.c.id % len(COLORS) == i, name) for i, name in enumerate(COLORS)))
    op.execute(projects.update().values(color=spread))
    op.add_column("users", sa.Column("pinned_project_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        "fk_users_pinned_project",
        "users",
        "projects",
        ["pinned_project_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    op.drop_constraint("fk_users_pinned_project", "users", type_="foreignkey")
    op.drop_column("users", "pinned_project_id")
    op.drop_column("projects", "color")
    op.drop_column("projects", "description")
