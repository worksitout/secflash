"""Linear and Jira issues for findings: which tracker an app sends issues to (apps.issue_tracker,
GitHub for every existing app), and on the github_issues rows which tracker each one is in, its id
there and the key a person reads.

Revision ID: 0039
Revises: 0038
Create Date: 2026-11-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0039"
down_revision: str | None = "0038"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "apps", sa.Column("issue_tracker", sa.String(16), nullable=False, server_default="github")
    )
    op.add_column(
        "github_issues",
        sa.Column("tracker", sa.String(16), nullable=False, server_default="github"),
    )
    op.add_column(
        "github_issues", sa.Column("ref", sa.String(64), nullable=False, server_default="")
    )
    op.add_column(
        "github_issues", sa.Column("key", sa.String(64), nullable=False, server_default="")
    )


def downgrade() -> None:
    op.execute("DELETE FROM github_issues WHERE tracker <> 'github'")
    op.execute("UPDATE apps SET github_issues = false WHERE issue_tracker <> 'github'")
    op.drop_column("github_issues", "key")
    op.drop_column("github_issues", "ref")
    op.drop_column("github_issues", "tracker")
    op.drop_column("apps", "issue_tracker")
