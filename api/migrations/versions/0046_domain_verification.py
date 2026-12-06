"""Domain verification per app: the token the owner publishes (a DNS TXT record or a file on the
site), how and when it was found, the newest check, its failure text and the failures in a row.
Also the domain_unverified alert kind, switched on for installs that picked their alert kinds.

Revision ID: 0046
Revises: 0045
Create Date: 2026-11-09
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0046"
down_revision: str | None = "0045"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_KIND = "domain_unverified"


def upgrade() -> None:
    op.add_column("apps", sa.Column("domain_token", sa.String(length=64), nullable=True))
    op.add_column("apps", sa.Column("domain_method", sa.String(length=8), nullable=True))
    op.add_column(
        "apps", sa.Column("domain_verified_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "apps", sa.Column("domain_checked_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "apps", sa.Column("domain_error", sa.Text(), server_default="", nullable=False)
    )
    op.add_column(
        "apps", sa.Column("domain_failures", sa.Integer(), server_default="0", nullable=False)
    )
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
    for column in (
        "domain_failures",
        "domain_error",
        "domain_checked_at",
        "domain_verified_at",
        "domain_method",
        "domain_token",
    ):
        op.drop_column("apps", column)
