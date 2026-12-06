"""Confidence on findings: the level (4 proven, 3 strong, 2 plausible, 1 weak), its one-line
reason and what is missing for a higher level. Existing rows are filled by the same rules new
scans use (core.confidence), read from each row's stored evidence.

Revision ID: 0068
Revises: 0067
Create Date: 2026-11-16
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from core.confidence import assess

revision: str = "0068"
down_revision: str | None = "0067"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BATCH = 500


def backfill(conn: sa.Connection) -> int:
    """Every finding's confidence from its stored row. Old evidence shapes are read defensively
    by the rules themselves; a row whose evidence is not a JSON object gets its kind's default."""
    findings = sa.table(
        "findings",
        sa.column("id", sa.Integer),
        sa.column("check_id", sa.String),
        sa.column("severity", sa.String),
        sa.column("category", sa.String),
        sa.column("source", sa.String),
        sa.column("location", sa.String),
        sa.column("evidence", sa.JSON),
        sa.column("confidence", sa.SmallInteger),
        sa.column("confidence_reason", sa.Text),
        sa.column("confidence_hint", sa.Text),
    )
    done, last = 0, 0
    while True:
        rows = conn.execute(
            sa.select(
                findings.c.id,
                findings.c.check_id,
                findings.c.severity,
                findings.c.category,
                findings.c.source,
                findings.c.location,
                findings.c.evidence,
            )
            .where(findings.c.id > last)
            .order_by(findings.c.id)
            .limit(BATCH)
        ).all()
        if not rows:
            return done
        for row in rows:
            evidence = row.evidence
            if isinstance(evidence, str):
                try:
                    evidence = json.loads(evidence)
                except ValueError:
                    evidence = None
            got = assess(
                row.check_id, row.severity, evidence, row.category, row.source, row.location
            )
            conn.execute(
                findings.update()
                .where(findings.c.id == row.id)
                .values(
                    confidence=got.level, confidence_reason=got.reason, confidence_hint=got.hint
                )
            )
        done += len(rows)
        last = rows[-1].id


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("confidence", sa.SmallInteger(), nullable=False, server_default="2"),
    )
    op.add_column(
        "findings", sa.Column("confidence_reason", sa.Text(), nullable=False, server_default="")
    )
    op.add_column(
        "findings", sa.Column("confidence_hint", sa.Text(), nullable=False, server_default="")
    )
    op.create_index("ix_findings_confidence", "findings", ["confidence"])
    backfill(op.get_bind())


def downgrade() -> None:
    op.drop_index("ix_findings_confidence", table_name="findings")
    op.drop_column("findings", "confidence_hint")
    op.drop_column("findings", "confidence_reason")
    op.drop_column("findings", "confidence")
