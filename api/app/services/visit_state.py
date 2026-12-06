"""Whether the site's firewall stopped the newest page visit of an app, in the one shape every
page that builds on the visit shows: who blocked it, when, the sentence, the way out with the link
to the app's request header setting, and when a visit last got through (the stored picture the
pages keep showing). None when the newest visit saw the site, or none ever ran.
Uses: app.services.check_results. Used by: app.services (inventory_lists, inventory_data_map,
re_exposure, summary, report_runs), app.mcptools.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.services.check_results import block_now, latest_good

VISIT = "page_visit"
FIX = (
    "Set the app's request header in App settings (on Vercel: Protection Bypass for Automation), "
    "or allow this server's address in the site's firewall."
)


def who(block: dict[str, Any]) -> str:
    return f"{block['vendor']}'s firewall" if block.get("vendor") else "The site's firewall"


def sentence(block: dict[str, Any]) -> str:
    by = f"{block['vendor']}'s firewall" if block.get("vendor") else "the site's firewall"
    return f"Couldn't check: {by} blocked the visit."


def settings_link(app_id: int) -> str:
    return f"/apps/{app_id}/settings#custom-header"


def shape(block: dict[str, Any], app_id: int, last_good_at: str | None) -> dict[str, Any]:
    """A stored block as the pages show it."""
    return {
        "vendor": str(block.get("vendor") or ""),
        "kind": str(block.get("kind") or ""),
        "evidence": str(block.get("evidence") or ""),
        "at": block.get("at"),
        "last_good_at": last_good_at,
        "text": sentence(block),
        "fix": FIX,
        "settings": settings_link(app_id),
    }


def visit_block(db: Session, app_id: int, source: str = VISIT) -> dict[str, Any] | None:
    """The block of the newest result of the visit (or of a check that reads it), as shown."""
    block = block_now(db, app_id, source)
    if block is None:
        return None
    good = latest_good(db, app_id, source)
    return shape(block, app_id, good.at.isoformat() if good is not None else None)
