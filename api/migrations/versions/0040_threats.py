"""Threat matching: inventory_items, threats, threat_matches and threat_feeds.

Revision ID: 0040
Revises: 0039
Create Date: 2026-11-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0040"
down_revision: str | None = "0039"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "inventory_items",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_type", sa.String(length=16), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("purl", sa.String(length=512), nullable=False),
        sa.Column("exposure", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint(
            "source_type", "source_id", "ecosystem", "name", "version", name="uq_inventory_item"
        ),
    )
    op.create_index("ix_inventory_name", "inventory_items", ["ecosystem", "name"])
    op.create_table(
        "threats",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("ref", sa.String(length=128), nullable=False, unique=True),
        sa.Column("aliases", sa.JSON(), nullable=False),
        sa.Column("cves", sa.JSON(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("exploited", sa.Boolean(), nullable=False),
        sa.Column("exploited_on", sa.String(length=10), nullable=True),
        sa.Column("epss", sa.Float(), nullable=True),
        sa.Column("serious", sa.Boolean(), nullable=False),
        sa.Column("packages", sa.JSON(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("alerted_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "threat_matches",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "threat_id",
            sa.Integer(),
            sa.ForeignKey("threats.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_type", sa.String(length=16), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("exposure", sa.String(length=16), nullable=False),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("fixed_version", sa.String(length=128), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fixed_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint(
            "threat_id",
            "source_type",
            "source_id",
            "ecosystem",
            "name",
            "version",
            name="uq_threat_match",
        ),
    )
    op.create_index("ix_threat_matches_threat_id", "threat_matches", ["threat_id"])
    op.create_index("ix_threat_match_source", "threat_matches", ["source_type", "source_id"])
    op.create_table(
        "threat_feeds",
        sa.Column("name", sa.String(length=64), primary_key=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ok_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cursor", sa.String(length=64), nullable=False),
        sa.Column("etag", sa.String(length=255), nullable=False),
        sa.Column("behind", sa.Boolean(), nullable=False),
        sa.Column("seeded", sa.Boolean(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("threat_feeds")
    op.drop_index("ix_threat_match_source", table_name="threat_matches")
    op.drop_index("ix_threat_matches_threat_id", table_name="threat_matches")
    op.drop_table("threat_matches")
    op.drop_table("threats")
    op.drop_index("ix_inventory_name", table_name="inventory_items")
    op.drop_table("inventory_items")
