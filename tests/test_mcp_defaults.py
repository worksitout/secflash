"""Tests for the MCP defaults (MCP → Defaults): read only until an admin changes them, an admin
saves a preset or a custom mix (stored in the settings table, logged), a member reads them but
can't change them, a member's preselected mix blocks the admin-only tools, unknown or attack-style
tools are refused, going back to read only clears the setting, a broken stored value reads as read
only, and a token created without naming its access is still read only whatever the defaults say.

Uses: fastapi.testclient, tests.helpers, app.services (mcp_permissions, mcp_defaults, settings).
Used by: pytest.
"""

from sqlalchemy.orm import Session

from app.services import mcp_defaults
from app.services import mcp_permissions as perms
from app.services.settings import get_setting, set_setting
from tests.helpers import client, invite_user, setup_admin

URL = "/api/mcp-tokens/defaults"


def test_defaults_start_read_only_and_an_admin_changes_them(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    first = admin.get(URL).json()
    assert first["scope"] == "read" and first["summary"] == "read only"
    assert first["modes"] == perms.preset_modes("read")
    assert first["preselect"]["scope"] == "read"

    r = admin.put(URL, json={"scope": "careful"})
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "careful" and r.json()["preselect"]["scope"] == "careful"
    assert admin.get(URL).json()["modes"]["run_scan"] == "ask"

    mix = {**perms.preset_modes("read"), "run_scan": "allow", "add_app": "ask"}
    out = admin.put(URL, json={"scope": "custom", "modes": mix}).json()
    assert out["scope"] == "custom" and out["modes"]["run_scan"] == "allow"
    assert out["summary"] == "custom (14 allowed, 1 ask first)"
    events = admin.get("/api/events", params={"kind": "mcp_defaults_changed"}).json()
    assert any("custom (14 allowed, 1 ask first)" in e["message"] for e in events)

    # A mix equal to a preset is stored as it; read only clears the setting.
    same = admin.put(URL, json={"scope": "custom", "modes": perms.preset_modes("full")}).json()
    assert same["scope"] == "full"
    assert admin.put(URL, json={"scope": "read"}).json()["scope"] == "read"
    db.expire_all()
    assert get_setting(db, mcp_defaults.KEY) == ""


def test_defaults_refuse_unknown_and_attack_tools(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    for tool in ("zap_full", "load_test", "nope"):
        r = admin.put(URL, json={"scope": "custom", "modes": {tool: "allow"}})
        assert r.status_code == 422 and tool in r.text
    bad = admin.put(URL, json={"scope": "custom", "modes": {"get_approvals": "ask"}})
    assert bad.status_code == 422
    assert admin.put(URL, json={"scope": "root"}).status_code == 422
    assert admin.get(URL).json()["scope"] == "read"


def test_member_reads_defaults_but_cannot_change_them(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    assert admin.put(URL, json={"scope": "full"}).status_code == 200

    assert member.put(URL, json={"scope": "read"}).status_code == 403
    assert member.put(URL, json={"scope": "custom", "modes": {}}).status_code == 403
    assert admin.get(URL).json()["scope"] == "full"

    # A member sees the defaults, but their own new token starts without the admin-only tools.
    seen = member.get(URL).json()
    assert seen["scope"] == "full"
    pre = seen["preselect"]
    assert pre["scope"] == "custom"
    for name in perms.ADMIN_TOOLS:
        assert pre["modes"][name] == "block", name
    assert pre["modes"]["run_scan"] == "allow"
    # Taking that preselection gives a token with nothing capped.
    t = member.post("/api/mcp-tokens", json={"name": "Mine", **pre}).json()
    assert t["capped"] == []


def test_token_without_access_stays_read_only_and_bad_storage_reads_as_read(
    db: Session,
) -> None:
    admin = client()
    setup_admin(admin)
    assert admin.put(URL, json={"scope": "full"}).status_code == 200
    # The defaults only preselect in the dashboard: the API's own default stays read only.
    t = admin.post("/api/mcp-tokens", json={"name": "Plain"}).json()
    assert t["scope"] == "read"

    set_setting(db, mcp_defaults.KEY, "{not json", secret=False)
    db.commit()
    assert admin.get(URL).json()["scope"] == "read"
    set_setting(db, mcp_defaults.KEY, '{"scope": "custom", "modes": {"zap_full": "allow"}}')
    db.commit()
    assert admin.get(URL).json()["scope"] == "read"
