"""Reads raw check results: the newest one a check saved for an app, the newest one that really
saw the site (latest_good), and whether the newest one was stopped by the site's firewall
(block_now). A blocked result holds only {"blocked": {...}}: pages keep showing the last good one
and say the newer look couldn't check.

Uses: app.models.CheckResult, core.host_block. Used by: app.services (summary, re_exposure,
inventory_lists, inventory_data_map, visit_state), app.routes.speed, app.mcptools.apps,
worker.jobs (page_visit, js_checks, re_exposure.static, re_exposure.probe, security.cors,
visit_block).
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import CheckResult
from core.host_block import page_data_is_blocked

BLOCKED = "blocked"  # the key a result stopped by the site's firewall carries
LEGACY_LOOKBACK = 10  # page visits looked through for one that isn't an old unmarked block


def latest_result(db: Session, app_id: int, source: str) -> CheckResult | None:
    """The newest result of one check (its source) for an app, or None if it never ran."""
    return db.scalar(
        select(CheckResult)
        .where(CheckResult.app_id == app_id, CheckResult.source == source)
        .order_by(CheckResult.id.desc())
        .limit(1)
    )


def latest_good(db: Session, app_id: int, source: str) -> CheckResult | None:
    """The newest result that wasn't stopped by the site's firewall, or None. A page visit saved
    before results carried the block marker is checked by its status and scripts: a visit whose
    every page was a firewall's challenge page isn't a good one."""
    rows = db.scalars(
        select(CheckResult)
        .where(
            CheckResult.app_id == app_id,
            CheckResult.source == source,
            CheckResult.data[BLOCKED].as_string().is_(None),
        )
        .order_by(CheckResult.id.desc())
        .limit(LEGACY_LOOKBACK if source == "page_visit" else 1)
    )
    for row in rows:
        if source != "page_visit" or not page_data_is_blocked((row.data or {}).get("pages") or []):
            return row
    return None


def block_of(row: CheckResult | None) -> dict[str, Any] | None:
    """The block a result carries (vendor, kind, evidence, url, status), with when it happened."""
    block = (row.data or {}).get(BLOCKED) if row is not None else None
    if not isinstance(block, dict) or row is None:
        return None
    return {**block, "at": row.at.isoformat()}


def block_now(db: Session, app_id: int, source: str) -> dict[str, Any] | None:
    """The block of the newest result of this check, or None when the newest one looked."""
    return block_of(latest_result(db, app_id, source))
