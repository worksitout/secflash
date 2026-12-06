"""The visitor data map as the Inventory page and MCP read it: the newest page visit's stored map
(senders, companies, one flow per kind of data, the consent phases), each flagged flow joined to
its issue. Read-only; an install that never ran the newer page visit answers "not visited".
A flow the logged-in visit saw leave with a test account's own value reads "proven"
(app.services.access_check).
Uses: app.services (check_results, access_check), app.models, core.codes.
Used by: app.routes.inventory, app.mcptools.inventory, app.services.inventory_lists.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Finding
from app.services import access_check, visit_state
from app.services.check_results import latest_good
from core.codes import resolve

SOURCE = "page_visit"
FLAGS = (
    "privacy.personal_data_to_advertiser",
    "privacy.sent_after_no",
    "privacy.sent_before_choice",
    "privacy.id_in_page_address",
)
# An issue someone marked as expected or chose to ignore no longer needs a look.
SETTLED = {"expected", "ignored", "fixed"}
KIND_WORDS = {
    "ip": "IP address",
    "page_address": "Page address",
    "page_address_id": "Page address with an ID",
    "visitor_id": "Visitor ID",
    "own_cookie": "Its own cookie",
    "user_id": "User ID",
    "email": "Email address",
    "phone": "Phone number",
    "name": "Name",
}
EMPTY: dict[str, Any] = {
    "visited": False,
    "checked_at": None,
    "pages": 0,
    "consent": None,
    "searched": [],
    "skipped": 0,
    "senders": [],
    "destinations": [],
    "flows": [],
}


def stored(db: Session, app: App) -> tuple[dict[str, Any] | None, Any]:
    """The map of the newest page visit that saw the site and its result row, or (None, row)
    when it has none."""
    row = latest_good(db, app.id, SOURCE)
    data = row.data.get("data_map") if row is not None and isinstance(row.data, dict) else None
    return (data if isinstance(data, dict) else None), row


def _issues(db: Session, app: App) -> dict[tuple[str, str], Finding]:
    """(check, company id) -> its issue; the location ends in #data-map=<company id>."""
    rows = db.scalars(select(Finding).where(Finding.app_id == app.id, Finding.check_id.in_(FLAGS)))
    return {(f.check_id, f.location.rsplit("#data-map=", 1)[-1]): f for f in rows}


def data_map(db: Session, app: App) -> dict[str, Any]:
    data, row = stored(db, app)
    blocked = visit_state.visit_block(db, app.id)
    if data is None or row is None:
        return {**EMPTY, "blocked": blocked}
    issues = _issues(db, app)
    # What the logged-in visit saw leave with a test account's known value is proven, also
    # where the logged-out visit could only decode it.
    proven = access_check.proven_sent(db, app.id)
    flows = []
    for flow in data.get("flows") or []:
        form = proven.get((str(flow.get("destination")), str(flow.get("kind"))))
        if form is not None and flow.get("proof") != "proven":
            flow = {**flow, "proof": "proven", "form": form or flow.get("form", "")}
        linked = []
        for flag in flow.get("flags") or []:
            issue = issues.get((flag, str(flow.get("destination"))))
            if issue is not None:
                linked.append(
                    {
                        "id": issue.id,
                        "check_id": flag,
                        "code": resolve(flag, "privacy").code,
                        "status": issue.status,
                    }
                )
        flows.append(
            {
                **{k: v for k, v in flow.items() if k != "flags"},
                "issues": linked,
                "needs_look": any(i["status"] not in SETTLED for i in linked),
            }
        )
    return {
        "visited": True,
        "checked_at": row.at,
        "pages": len(row.data.get("pages") or []),
        "consent": data.get("consent"),
        "searched": data.get("searched") or [],
        "skipped": int(data.get("skipped") or 0),
        "senders": data.get("senders") or [],
        "destinations": data.get("destinations") or [],
        "flows": flows,
        "blocked": blocked,
    }


def kinds_by_host(data: dict[str, Any] | None) -> dict[str, str]:
    """Host -> the kinds of data its company gets, in words, for the Third parties table."""
    if not data:
        return {}
    kinds: dict[str, list[str]] = {}
    for flow in data.get("flows") or []:
        word = KIND_WORDS.get(str(flow.get("kind")), "")
        if word and flow.get("hashed"):
            word += " (hashed)"
        seen = kinds.setdefault(str(flow.get("destination")), [])
        if word and word not in seen:
            seen.append(word)
    return {
        str(host): ", ".join(kinds.get(str(dest.get("id")), []))
        for dest in data.get("destinations") or []
        for host in dest.get("hosts") or []
    }
