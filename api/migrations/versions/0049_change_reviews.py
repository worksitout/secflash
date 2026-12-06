"""Pull request reviews: change_reviews (one row per pull request and head commit: what the change
added, the verdict, what reached GitHub) and the per-app switch on apps (pr_review, its fail floor,
why it paused, the newest review's outcome).

Revision ID: 0049
Revises: 0048
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0049"
down_revision: str | None = "0048"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "apps", sa.Column("pr_review", sa.Boolean(), server_default=sa.false(), nullable=False)
    )
    op.add_column(
        "apps",
        sa.Column(
            "pr_review_fail_on", sa.String(length=16), server_default="critical", nullable=False
        ),
    )
    op.add_column(
        "apps", sa.Column("pr_review_paused", sa.Text(), server_default="", nullable=False)
    )
    op.add_column("apps", sa.Column("pr_review_last", sa.JSON(), nullable=True))
    op.create_table(
        "change_reviews",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("app_id", sa.Integer(), nullable=False),
        sa.Column("repo", sa.String(length=201), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("head_sha", sa.String(length=64), nullable=False),
        sa.Column("base_ref", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("verdict", sa.String(length=8), server_default="", nullable=False),
        sa.Column("error", sa.Text(), server_default="", nullable=False),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("posted", sa.JSON(), nullable=True),
        sa.Column("comment_id", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["app_id"], ["apps.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "app_id", "repo", "number", "head_sha", name="uq_change_reviews_head"
        ),
    )
    op.create_index("ix_change_reviews_app_id", "change_reviews", ["app_id"])
    op.create_index("ix_change_reviews_created_at", "change_reviews", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_change_reviews_created_at", table_name="change_reviews")
    op.drop_index("ix_change_reviews_app_id", table_name="change_reviews")
    op.drop_table("change_reviews")
    op.drop_column("apps", "pr_review_last")
    op.drop_column("apps", "pr_review_paused")
    op.drop_column("apps", "pr_review_fail_on")
    op.drop_column("apps", "pr_review")
