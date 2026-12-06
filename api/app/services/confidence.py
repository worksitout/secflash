"""Confidence on stored findings: sets the level, reason and hint on a row from what is stored on
it (core.confidence holds the rules), recomputes every row after the rules change, and gives the
SQL pieces the lists share: the order within one severity and the filter by level.
To recompute after a rule change: call recompute(db) and commit, from a new migration or a
worker shell. It is safe to run again.
Uses: core.confidence, app.models. Used by: app.services.findings, app.routes (issues, home),
app.services (reports, summary), app.mcptools.issues, tests.
"""

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding
from core.confidence import LEVELS, WORDS, assess

BATCH = 500

# Within one severity the most confident comes first.
CONFIDENCE_ORDER = Finding.confidence.desc()


def set_confidence(f: Finding) -> None:
    got = assess(f.check_id, f.severity, f.evidence, f.category, f.source, f.location)
    f.confidence, f.confidence_reason, f.confidence_hint = got.level, got.reason, got.hint


def recompute(db: Session) -> int:
    """Every finding's confidence again, in batches by id. Returns how many rows changed."""
    changed, last = 0, 0
    while True:
        rows = list(
            db.scalars(select(Finding).where(Finding.id > last).order_by(Finding.id).limit(BATCH))
        )
        if not rows:
            return changed
        for f in rows:
            before = (f.confidence, f.confidence_reason, f.confidence_hint)
            set_confidence(f)
            changed += before != (f.confidence, f.confidence_reason, f.confidence_hint)
        last = rows[-1].id
        db.flush()


def parse_levels(words: Iterable[str]) -> list[int]:
    """Level words from a query ("weak", "Strong") as numbers. Raises ValueError on another."""
    out = []
    for w in words:
        level = LEVELS.get(w.strip().lower())
        if level is None:
            raise ValueError(f"confidence is one of: {', '.join(WORDS.values())}")
        out.append(level)
    return out
