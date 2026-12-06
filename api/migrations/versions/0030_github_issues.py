"""GitHub issues for findings: the per-app opt-in (apps.github_issues, its lowest severity, why
the sync paused itself and the newest sync's counts), the github_issues table (finding ↔ GitHub
issue number in a repo, its state and last sync) and the github_sync_paused alert kind, switched
on for installs that picked their alert kinds.

Revision ID: 0030
Revises: 0029
Create Date: 2026-10-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0030"
down_revision: str | None = "0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KIND = "github_sync_paused"


def upgrade() -> None:
    op.add_column(
        "apps", sa.Column("github_issues", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.add_column(
        "apps",
        sa.Column(
            "github_issues_min_severity",
            sa.String(16),
            nullable=False,
            server_default="critical",
        ),
    )
    op.add_column(
        "apps", sa.Column("github_issues_paused", sa.Text(), nullable=False, server_default="")
    )
    op.add_column("apps", sa.Column("github_issues_last", sa.JSON(), nullable=True))
    op.create_table(
        "github_issues",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "app_id", sa.Integer(), sa.ForeignKey("apps.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "finding_id",
            sa.Integer(),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("repo", sa.String(201), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("url", sa.String(512), nullable=False),
        sa.Column("state", sa.String(16), nullable=False, server_default="open"),
        sa.Column("closed_reason", sa.String(16), nullable=False, server_default=""),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "synced_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("finding_id", "repo", name="uq_github_issues_finding_repo"),
    )
    op.create_index("ix_github_issues_app_id", "github_issues", ["app_id"])
    op.create_index("ix_github_issues_finding_id", "github_issues", ["finding_id"])
    # Installs that picked their alert kinds get the new one on; "none" (all off) stays off.
    conn = op.get_bind()
    raw = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'alerts_enabled'")).scalar()
    if raw and raw != "none":
        kinds = [k for k in raw.split(",") if k.strip()]
        if NEW_KIND not in kinds:
            kinds.append(NEW_KIND)
        conn.execute(
            sa.text("UPDATE settings SET value = :v WHERE key = 'alerts_enabled'"),
            {"v": ",".join(kinds)},
        )


def downgrade() -> None:
    op.drop_index("ix_github_issues_finding_id", "github_issues")
    op.drop_index("ix_github_issues_app_id", "github_issues")
    op.drop_table("github_issues")
    op.drop_column("apps", "github_issues_last")
    op.drop_column("apps", "github_issues_paused")
    op.drop_column("apps", "github_issues_min_severity")
    op.drop_column("apps", "github_issues")
