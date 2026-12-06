"""Apps that still hold exactly the old default repo_exclude pick up the test-file patterns
(`*.test.*`, `*.spec.*`, `__fixtures__`, `__mocks__`). A list the owner edited is left alone.

Revision ID: 0064
Revises: 0063
Create Date: 2026-11-11
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = "node_modules\nvendor\ndist\nbuild\ntest\ntests\n__tests__\nfixtures\ntestdata"
NEW = OLD + "\n__fixtures__\n__mocks__\n*.test.*\n*.spec.*"


def upgraded(stored: str) -> str:
    """The list an app should hold after this migration."""
    return NEW if stored.strip() == OLD else stored


def upgrade() -> None:
    op.get_bind().exec_driver_sql(
        "UPDATE apps SET repo_exclude = %(new)s WHERE trim(repo_exclude) = %(old)s",
        {"new": NEW, "old": OLD},
    )


def downgrade() -> None:
    op.get_bind().exec_driver_sql(
        "UPDATE apps SET repo_exclude = %(old)s WHERE repo_exclude = %(new)s",
        {"new": NEW, "old": OLD},
    )
