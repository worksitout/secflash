"""Apps that still hold exactly the last default repo_exclude pick up the test folders and file
names of Ruby, Go, Python and Elixir (`spec`, `fixture`, `*_spec.*`, `*_test.*`). A list the
owner edited is left alone.

Revision ID: 0073
Revises: 0067
Create Date: 2026-11-16
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0073"
# Written on a branch where 0067 was the newest. When migrations 0068 to 0072 are merged in, point
# this at the newest of them, so there is one head.
down_revision: str | None = "0068"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OLD = (
    "node_modules\nvendor\ndist\nbuild\ntest\ntests\n__tests__\nfixtures\ntestdata"
    "\n__fixtures__\n__mocks__\n*.test.*\n*.spec.*"
)
NEW = OLD + "\nspec\nfixture\n*_spec.*\n*_test.*"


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
