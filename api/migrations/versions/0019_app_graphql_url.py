"""GraphQL endpoint per app: where ZAP's active scan imports the schema from (by introspection),
like the OpenAPI file. Empty means no import.

Revision ID: 0019
Revises: 0018
Create Date: 2026-10-17
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("apps", sa.Column("graphql_url", sa.String(length=2048), nullable=True))


def downgrade() -> None:
    op.drop_column("apps", "graphql_url")
