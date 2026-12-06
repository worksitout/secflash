"""New-subdomain alerts: the names seen under each domain (watched_domains, domain_names) and the
alert kind new_subdomain. Installs that picked their alert kinds get it on, like every new kind
before; "none" (all off) stays off. Going back drops the tables and leaves the kind list alone: an
older version ignores kinds it doesn't know.

Revision ID: 0087
Revises: 0086
Create Date: 2026-11-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0087"
down_revision: str | None = "0086"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KINDS = ("new_subdomain",)


def upgrade() -> None:
    op.create_table(
        "watched_domains",
        sa.Column("domain", sa.String(length=253), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("certs_read_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_table(
        "domain_names",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "domain",
            sa.String(length=253),
            sa.ForeignKey("watched_domains.domain", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("host", sa.String(length=253), nullable=False),
        sa.Column("wildcard", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cert_logged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cert_issuer", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("is_new", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("reported_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("domain", "host", name="uq_domain_names_host"),
    )
    op.create_index("ix_domain_names_domain", "domain_names", ["domain"])

    conn = op.get_bind()
    raw = conn.execute(sa.text("SELECT value FROM settings WHERE key = 'alerts_enabled'")).scalar()
    if not raw or raw == "none":
        return
    kinds = [k.strip() for k in raw.split(",") if k.strip()]
    kinds += [k for k in NEW_KINDS if k not in kinds]
    conn.execute(
        sa.text("UPDATE settings SET value = :v WHERE key = 'alerts_enabled'"),
        {"v": ",".join(kinds)},
    )


def downgrade() -> None:
    op.drop_index("ix_domain_names_domain", table_name="domain_names")
    op.drop_table("domain_names")
    op.drop_table("watched_domains")
