"""Consent buttons per app: apps.consent_reject_selector and apps.consent_accept_selector, the CSS
selectors an admin sets when the consent check can't find the banner's buttons by itself.

Revision ID: 0056
Revises: 0055
Create Date: 2026-11-10
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0056"
down_revision: str | None = "0055"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("consent_reject_selector", sa.String(300), nullable=True))
    op.add_column("apps", sa.Column("consent_accept_selector", sa.String(300), nullable=True))


def downgrade() -> None:
    op.drop_column("apps", "consent_accept_selector")
    op.drop_column("apps", "consent_reject_selector")
