"""Install-wide scan switches, set in the dashboard only (Settings, Advanced), never over MCP.
Deep image scans: whether the code scan reads a base image's libraries, keys and settings as well
as its operating system packages; on unless an admin turned it off. Key checks: whether the code
scan asks the service that issued a found key if the key still works (the key is sent to that
service); off unless an admin turned it on. A key whose issue someone marked as expected or
accepted (a decoy key planted to set off an alarm when used) is never asked about: quiet_key_rules
names those keys' kinds, and the code scan leaves every key of those kinds unasked.
Uses: app.services.settings, app.services.events, app.models (Finding, User). Used by:
app.routes.scan_options, worker.jobs.code_scan.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, User
from app.services.events import log_event
from app.services.settings import get_setting, set_setting

DEEP_IMAGE_SCANS = "deep_image_scans"
OFF = "off"  # the only stored value: an install that never touched the switch has it on
KEY_CHECKS = "key_checks"
ON = "on"  # the only stored value: an install that never touched the switch has it off


def deep_image_scans(db: Session) -> bool:
    return get_setting(db, DEEP_IMAGE_SCANS) != OFF


def set_deep_image_scans(db: Session, on: bool, user: User | None = None) -> None:
    if on == deep_image_scans(db):
        return
    set_setting(db, DEEP_IMAGE_SCANS, "" if on else OFF)
    state = "on" if on else "off"
    log_event(db, "settings_changed", f"Deep image scans turned {state}", actor="user", user=user)


def key_checks(db: Session) -> bool:
    return get_setting(db, KEY_CHECKS) == ON


def set_key_checks(db: Session, on: bool, user: User | None = None) -> None:
    if on == key_checks(db):
        return
    set_setting(db, KEY_CHECKS, ON if on else "")
    state = "on" if on else "off"
    log_event(db, "settings_changed", f"Key checks turned {state}", actor="user", user=user)


SECRET_PREFIX = "code.secret."  # noqa: S105 (a check id prefix)
QUIET = ("expected", "ignored")  # marked as expected, or accepted with a reason


def quiet_key_rules(db: Session, *app_ids: int | None) -> set[str]:
    """The key scanner's rules of these apps' key issues (an app, and a preview's parent) that
    someone marked as expected or accepted: the code scan never sends a key of these kinds to its
    service, so a decoy key doesn't set off its own alarm (and doesn't come back as still
    working)."""
    rows = db.scalars(
        select(Finding.check_id).where(
            Finding.app_id.in_([i for i in app_ids if i is not None]),
            Finding.check_id.startswith(SECRET_PREFIX),
            Finding.status.in_(QUIET),
        )
    )
    return {c.removeprefix(SECRET_PREFIX) for c in rows}
