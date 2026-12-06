"""Tests for showing a saved key (POST /api/settings/secrets/{key}/reveal): admins only, a current
authenticator code each time (a wrong one or a replayed one is refused and counts toward the
lockout), only the write-only keys, and the activity log names the key, never the value. Also:
the login password is refused as a key (a browser fills it into password fields).

Uses: fastapi.testclient, pyotp, tests.helpers, app.models.Event. Used by: pytest.
"""

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Event, User
from tests.helpers import PASSWORD, client, invite_user, setup_admin

KEY = "AIzaSECRETVALUE123"
URL = "/api/settings/secrets/google_api_key/reveal"


def _code(db: Session, email: str, secret: str) -> str:
    """A code the server takes now: forget the last step used, as if 30 seconds went by."""
    db.query(User).filter_by(email=email).update({"totp_last_step": None})
    db.commit()
    return pyotp.TOTP(secret).now()


def test_admin_sees_the_key_with_a_current_code(db: Session) -> None:
    c = client()
    secret, _ = setup_admin(c)
    assert c.put("/api/settings", json={"google_api_key": KEY}).status_code == 200
    r = c.post(URL, json={"code": _code(db, "admin@example.com", secret)})
    assert r.status_code == 200, r.text
    assert r.json() == {"value": KEY}
    # The log names the key and who saw it, never the value.
    ev = db.scalar(select(Event).where(Event.kind == "key_shown"))
    assert ev is not None and ev.user_name == f"User {ev.user_id}"
    assert "google_api_key" in ev.message and ev.data == {"key": "google_api_key"}
    assert KEY not in ev.message and KEY not in str(ev.data)


def test_wrong_and_replayed_codes_are_refused(db: Session) -> None:
    c = client()
    secret, _ = setup_admin(c)
    c.put("/api/settings", json={"google_api_key": KEY})
    r = c.post(URL, json={"code": "000000"})
    assert r.status_code == 403 and "code" in r.json()["detail"]
    code = _code(db, "admin@example.com", secret)
    assert c.post(URL, json={"code": code}).status_code == 200
    replay = c.post(URL, json={"code": code})
    assert replay.status_code == 403 and "value" not in replay.json()
    assert db.scalar(select(Event).where(Event.kind == "key_shown").offset(1)) is None


def test_wrong_codes_count_toward_the_lockout(db: Session) -> None:
    c = client()
    secret, _ = setup_admin(c)
    c.put("/api/settings", json={"google_api_key": KEY})
    for _ in range(5):
        assert c.post(URL, json={"code": "000000"}).status_code == 403
    r = c.post(URL, json={"code": _code(db, "admin@example.com", secret)})
    assert r.status_code == 429


def test_only_saved_secret_keys(db: Session) -> None:
    c = client()
    setup_admin(c)
    body = {"code": "000000"}
    # A plain setting or a made-up name is not a key that can be shown.
    assert c.post("/api/settings/secrets/smtp_host/reveal", json=body).status_code == 404
    assert c.post("/api/settings/secrets/nope/reveal", json=body).status_code == 404
    # A real key that was never saved: nothing to show.
    assert c.post("/api/settings/secrets/ntfy_url/reveal", json=body).status_code == 404
    assert c.post(URL, json={"code": ""}).status_code == 422
    assert db.scalar(select(Event).where(Event.kind == "key_shown")) is None


def test_members_cannot_see_keys(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    admin.put("/api/settings", json={"google_api_key": KEY})
    member, secret = invite_user(admin)
    r = member.post(URL, json={"code": _code(db, "member@example.com", secret)})
    assert r.status_code == 403 and KEY not in r.text


def test_the_login_password_is_never_saved_as_a_key(db: Session) -> None:
    """Browsers fill a saved login password into any password field. Saving it as a key would
    store the password and break the integration, so it's refused."""
    c = client()
    setup_admin(c)
    r = c.put("/api/settings", json={"github_token": PASSWORD})
    assert r.status_code == 400 and "login password" in r.json()["detail"]
    assert c.get("/api/settings").json()["secrets_set"]["github_token"] is False
    real = "github_pat_" + "a" * 82
    assert c.put("/api/settings", json={"github_token": real}).status_code == 200
