"""The OWASP Top 10 filter on issues: check the asked category ids ("a05" -> "A05") and turn them
into SQL. Codes are worked out from check_id (core.codes), so the filter resolves the check_ids
that exist and keeps those whose code carries one of the categories.
Uses: sqlalchemy, app.models, core.codes. Used by: app.routes.issues, app.mcptools.issues.
"""

from sqlalchemy import ColumnElement, and_, false, or_, select
from sqlalchemy.orm import Session

from app.models import Finding
from core.codes import OWASP_BY_ID, OWASP_TITLE, codes_in_owasp, resolve


def parse_owasp(values: list[str]) -> list[str]:
    """The asked category ids, upper-cased; ValueError naming any the Top 10 doesn't have."""
    ids = [v.strip().upper() for v in values if v.strip()]
    if bad := [v for v in ids if v not in OWASP_BY_ID]:
        raise ValueError(
            f"Unknown OWASP category {', '.join(bad)}; use A01 to A10 ({OWASP_TITLE})."
        )
    return ids


def owasp_cond(db: Session, ids: list[str]) -> ColumnElement[bool]:
    """Issues whose code is labelled with any of these OWASP Top 10 categories."""
    codes = codes_in_owasp(ids)
    pairs = db.execute(select(Finding.check_id, Finding.category).distinct()).all()
    hits = [
        and_(Finding.check_id == cid, Finding.category == cat)
        for cid, cat in pairs
        if (c := resolve(cid, cat)) is not None and c.code in codes
    ]
    return or_(*hits) if hits else false()
