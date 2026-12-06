"""Tests for Settings → Account self-service: change the password (current one first, breached
refused, other sessions end, this one stays), change the email (password plus an authenticator
code without a mail server; a one-time link sent to the new address with one, capped per hour,
that only its own person can use while logged in), move two-factor to a new phone (password and
current code, then a code from the new app; the old secret stops working, recovery codes are
new), the lockout on every step, and that there is no way to turn two-factor off.

Uses: fastapi.testclient, pyotp, tests.helpers, worker.jobs.deliver. Used by: pytest.
"""

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.main import app
from app.models import Job, User
from app.services.settings import set_setting
from tests.helpers import PASSWORD, client, invite_user, setup_admin
from worker.jobs import deliver

NEW_PASSWORD = "a brand new long passphrase"


def _code(db: Session, email: str, secret: str) -> str:
    """A code the server takes now: forget the last step used, as if 30 seconds went by."""
    db.query(User).filter_by(email=email).update({"totp_last_step": None})
    db.commit()
    return pyotp.TOTP(secret).now()


def _login(email: str, password: str, secret: str, db: Session) -> TestClient:
    c = client()
    assert c.post("/api/auth/login", json={"email": email, "password": password}).status_code == 200
    r = c.post("/api/auth/two-factor", json={"code": _code(db, email, secret)})
    assert r.status_code == 200, r.text
    return c


def test_change_password_ends_other_sessions(db: Session) -> None:
    c = client()
    secret, _ = setup_admin(c)
    other = _login("admin@example.com", PASSWORD, secret, db)
    url = "/api/auth/account/password"
    r = c.post(url, json={"current_password": "wrong one", "new_password": NEW_PASSWORD})
    assert r.status_code == 403 and "current password" in r.json()["detail"]
    r = c.post(url, json={"current_password": PASSWORD, "new_password": NEW_PASSWORD})
    assert r.status_code == 204, r.text
    assert c.get("/api/auth/me").status_code == 200  # this session stays
    assert other.get("/api/auth/me").status_code == 401  # the others end
    bad = client().post(
        "/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD}
    )
    assert bad.status_code == 401
    _login("admin@example.com", NEW_PASSWORD, secret, db)


def test_change_password_refuses_a_breached_one(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)
    monkeypatch.setattr("app.routes.auth.is_breached", lambda _pw: True)
    r = c.post(
        "/api/auth/account/password",
        json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert r.status_code == 400 and "breach" in r.json()["detail"]


def test_wrong_answers_count_toward_the_lockout(db: Session) -> None:
    c = client()
    setup_admin(c)
    body = {"current_password": "nope", "new_password": NEW_PASSWORD}
    for _ in range(5):
        assert c.post("/api/auth/account/password", json=body).status_code == 403
    assert c.post("/api/auth/account/password", json=body).status_code == 429
    r = c.post("/api/auth/account/two-factor/start", json={"password": PASSWORD, "code": "123456"})
    assert r.status_code == 429


def test_change_email_with_a_code_when_no_mail_server(db: Session) -> None:
    c = client()
    secret, _ = setup_admin(c)
    assert c.get("/api/auth/account/email-method").json()["method"] == "code"
    url = "/api/auth/account/email"
    body = {"new_email": "new@example.com", "password": PASSWORD, "code": "000000"}
    assert c.post(url, json=body).status_code == 403
    assert c.post(url, json={**body, "password": "wrong"}).status_code == 403
    body["code"] = _code(db, "admin@example.com", secret)
    r = c.post(url, json=body)
    assert r.status_code == 200 and r.json() == {"status": "changed", "email": "new@example.com"}
    assert c.get("/api/auth/me").json()["email"] == "new@example.com"
    # An address someone else uses is refused.
    invite_user(c, "taken@example.com")
    body = {"new_email": "taken@example.com", "password": PASSWORD, "code": "x" * 6}
    assert c.post(url, json=body).status_code == 409


def test_change_email_by_link_when_mail_is_set_up(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "smtp_host", "smtp.example.com")
    db.commit()
    assert c.get("/api/auth/account/email-method").json()["method"] == "link"
    url = "/api/auth/account/email"
    r = c.post(url, json={"new_email": "new@example.com", "password": PASSWORD})
    assert r.status_code == 200 and r.json()["status"] == "link_sent"
    assert c.get("/api/auth/me").json()["email"] == "admin@example.com"  # not yet
    job = db.scalar(select(Job).where(Job.kind == "account_email"))
    assert job is not None and job.payload["to"] == "new@example.com"
    token = job.payload["body"].split("confirm_email=")[1].split()[0]

    # The worker sends it and forgets the link.
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(deliver, "send_mail", lambda _db, to, subj, _b: sent.append((to, subj)))
    deliver.send_account_email(db, job)
    assert sent == [("new@example.com", "Confirm your new SecFlash email")]
    assert job.payload == {"to": "new@example.com", "sent": True}

    # Someone else, logged in, can't use it.
    member, _ = invite_user(c, "member@example.com")
    assert member.post(f"{url}/confirm", json={"token": token}).status_code == 403
    r = c.post(f"{url}/confirm", json={"token": token})
    assert r.status_code == 200 and r.json()["email"] == "new@example.com"
    # Once used it is dead (it names the old address).
    assert c.post(f"{url}/confirm", json={"token": token}).status_code == 403
    assert c.post(f"{url}/confirm", json={"token": "garbage"}).status_code == 403

    # At most 3 links an hour.
    for i in range(2):
        body = {"new_email": f"n{i}@example.com", "password": PASSWORD}
        assert c.post(url, json=body).status_code == 200
    r = c.post(url, json={"new_email": "n9@example.com", "password": PASSWORD})
    assert r.status_code == 429


def test_move_two_factor_to_a_new_phone(db: Session) -> None:
    c = client()
    old_secret, old_codes = setup_admin(c)
    start_url = "/api/auth/account/two-factor/start"
    r = c.post(start_url, json={"password": PASSWORD, "code": "000000"})
    assert r.status_code == 403
    r = c.post(
        start_url, json={"password": PASSWORD, "code": _code(db, "admin@example.com", old_secret)}
    )
    assert r.status_code == 200, r.text
    start = r.json()
    new_secret = start["secret"]
    assert new_secret != old_secret and "SecFlash" in start["otpauth_uri"]

    confirm_url = "/api/auth/account/two-factor/confirm"
    r = c.post(confirm_url, json={"sealed": start["sealed"], "code": "000000"})
    assert r.status_code == 403
    # The sealed secret is this person's only.
    member, _ = invite_user(c, "member@example.com")
    code = pyotp.TOTP(new_secret).now()
    assert (
        member.post(confirm_url, json={"sealed": start["sealed"], "code": code}).status_code == 400
    )
    r = c.post(confirm_url, json={"sealed": start["sealed"], "code": code})
    assert r.status_code == 200, r.text
    new_codes = r.json()["recovery_codes"]
    assert len(new_codes) == 10 and not set(new_codes) & set(old_codes)

    # The old phone's codes and the old recovery codes stop working; the new phone logs in.
    old = client()
    old.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    db.query(User).filter_by(email="admin@example.com").update({"totp_last_step": None})
    db.commit()
    assert (
        old.post("/api/auth/two-factor", json={"code": pyotp.TOTP(old_secret).now()}).status_code
        == 401
    )
    assert old.post("/api/auth/two-factor", json={"code": old_codes[0]}).status_code == 401
    _login("admin@example.com", PASSWORD, new_secret, db)


def test_there_is_no_way_to_turn_two_factor_off() -> None:
    paths = list(app.openapi()["paths"])
    assert not [p for p in paths if any(w in p for w in ("disable", "remove-two", "2fa/off"))]
    two_factor = [p for p in paths if "two-factor" in p]
    assert sorted(two_factor) == [
        "/api/auth/account/two-factor/confirm",
        "/api/auth/account/two-factor/start",
        "/api/auth/two-factor",
    ]
