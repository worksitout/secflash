"""Reads what the logged-in visit (worker.jobs.access) stored for an app: whether its newest run
looked or couldn't (a failed sign-in, the site's firewall), and which kinds of the test accounts'
own data it saw leave for another company, for the visitor data map's "Proven" level.
Uses: app.services.check_results. Used by: app.services (re_exposure, inventory_data_map,
report_runs), worker.jobs.access.run.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.services.check_results import BLOCKED, latest_result

SOURCE = "access_check"
COULDNT = "couldnt_check"  # the key a result carries when the visit never got to look
SETTINGS_ANCHOR = "#test-accounts"


def couldnt(data: dict[str, Any] | None) -> str:
    """Why a stored result couldn't check, or "" when it looked."""
    found = (data or {}).get(COULDNT)
    return str(found.get("reason") or "") if isinstance(found, dict) else ""


def state(db: Session, app_id: int) -> tuple[bool | None, str]:
    """(looked, note) for the newest run: None when it never ran; False with the reason when it
    couldn't check."""
    row = latest_result(db, app_id, SOURCE)
    if row is None:
        return None, ""
    data = row.data if isinstance(row.data, dict) else {}
    if isinstance(data.get(BLOCKED), dict):
        return False, "The site's firewall blocked the visit, so this couldn't be checked"
    reason = couldnt(data)
    return (False, reason) if reason else (True, "")


def proven_sent(db: Session, app_id: int) -> dict[tuple[str, str], str]:
    """(company id, kind of data) -> the form it was sent in, for what the newest logged-in
    visit proved leaving with a test account's known value."""
    row = latest_result(db, app_id, SOURCE)
    data = row.data if row is not None and isinstance(row.data, dict) else {}
    out: dict[tuple[str, str], str] = {}
    for flow in data.get("sent_while_signed_in") or []:
        if isinstance(flow, dict):
            out[(str(flow.get("destination")), str(flow.get("kind")))] = str(flow.get("form") or "")
    return out
