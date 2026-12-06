"""Tests for the deep image scans switch (Settings, General): on for an install that never touched
it, an admin turns it off and on again with one log entry per change, a member can neither read
nor set it, and the code scan's reader of it follows the stored value. The same for the key checks
switch, which is off for an install that never touched it.

Uses: tests.helpers, app.services.scan_options, app.models. Used by: pytest.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Event, Setting
from app.services import scan_options
from tests.helpers import client, invite_user, setup_admin

URL = "/api/settings/image-scans"


def _changes(db: Session) -> list[str]:
    rows = db.scalars(select(Event).where(Event.kind == "settings_changed").order_by(Event.id))
    return [e.message for e in rows if "image scans" in e.message]


def test_on_by_default_and_an_admin_switches_it(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    assert db.get(Setting, scan_options.DEEP_IMAGE_SCANS) is None
    assert scan_options.deep_image_scans(db) is True
    assert admin.get(URL).json() == {"deep": True}

    assert admin.put(URL, json={"deep": False}).json() == {"deep": False}
    db.expire_all()
    assert scan_options.deep_image_scans(db) is False
    assert admin.get(URL).json() == {"deep": False}
    # Saving what is already set changes nothing and logs nothing.
    assert admin.put(URL, json={"deep": False}).json() == {"deep": False}

    assert admin.put(URL, json={"deep": True}).json() == {"deep": True}
    db.expire_all()
    assert scan_options.deep_image_scans(db) is True
    assert _changes(db) == ["Deep image scans turned off", "Deep image scans turned on"]


def test_a_member_cannot_read_or_set_it(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    assert member.get(URL).status_code == 403
    assert member.put(URL, json={"deep": False}).status_code == 403
    assert scan_options.deep_image_scans(db) is True


def test_the_general_settings_route_refuses_it(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    # The same check guards the MCP tool that sets keys: the switch is the dashboard's only.
    r = admin.put("/api/settings", json={scan_options.DEEP_IMAGE_SCANS: "off"})
    assert r.status_code == 400
    assert scan_options.deep_image_scans(db) is True


KEYS_URL = "/api/settings/key-checks"


def test_key_checks_are_off_by_default_and_an_admin_switches_them(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    assert db.get(Setting, scan_options.KEY_CHECKS) is None
    assert scan_options.key_checks(db) is False
    assert admin.get(KEYS_URL).json() == {"live": False}

    assert admin.put(KEYS_URL, json={"live": True}).json() == {"live": True}
    db.expire_all()
    assert scan_options.key_checks(db) is True
    # Saving what is already set changes nothing and logs nothing.
    assert admin.put(KEYS_URL, json={"live": True}).json() == {"live": True}

    assert admin.put(KEYS_URL, json={"live": False}).json() == {"live": False}
    db.expire_all()
    assert scan_options.key_checks(db) is False
    rows = db.scalars(select(Event).where(Event.kind == "settings_changed").order_by(Event.id))
    changes = [e.message for e in rows if "Key checks" in e.message]
    assert changes == ["Key checks turned on", "Key checks turned off"]
    # The other switch is its own: untouched.
    assert scan_options.deep_image_scans(db) is True


def test_a_member_cannot_read_or_set_key_checks(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    assert member.get(KEYS_URL).status_code == 403
    assert member.put(KEYS_URL, json={"live": True}).status_code == 403
    assert scan_options.key_checks(db) is False


def test_the_general_settings_route_refuses_key_checks(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    # The same check guards the MCP tool that sets keys: the switch is the dashboard's only.
    r = admin.put("/api/settings", json={scan_options.KEY_CHECKS: "on"})
    assert r.status_code == 400
    assert scan_options.key_checks(db) is False
