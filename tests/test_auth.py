"""Tests for setup, login with required two-factor, rate limits, CSRF and invites.

Uses: tests.helpers, the db fixture. Used by: pytest.
"""

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import LoginAttempt, User
from tests.helpers import PASSWORD, client, next_code, setup_admin


def test_setup_once_then_login_needs_two_factor(db: Session) -> None:
    c = client()
    assert c.get("/api/auth/setup").json() == {"needs_setup": True}
    secret, codes = setup_admin(c)
    assert len(codes) == 10
    assert c.get("/api/auth/me").status_code == 200
    assert c.get("/api/auth/setup").json() == {"needs_setup": False}

    # A second setup is refused.
    c2 = client()
    start = c2.post("/api/auth/totp/start").json()
    r = c2.post(
        "/api/auth/setup",
        json={
            "email": "evil@example.com",
            "password": PASSWORD,
            "sealed": start["sealed"],
            "code": pyotp.TOTP(start["secret"]).now(),
        },
    )
    assert r.status_code == 403

    # Password alone doesn't log in.
    r = c2.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    assert r.status_code == 200 and r.json() == {"next": "two_factor"}
    assert c2.get("/api/auth/me").status_code == 401
    assert c2.get("/api/apps").status_code == 401
    # Setup used the current code; the next one (accepted one step early) logs in.
    step = db.query(User).one().totp_last_step
    r = c2.post("/api/auth/two-factor", json={"code": next_code(secret, step)})
    assert r.status_code == 200
    assert c2.get("/api/apps").status_code == 200


def test_a_non_ascii_two_factor_code_is_a_counted_failure(db: Session) -> None:
    c = client()
    setup_admin(c)
    c2 = client()
    c2.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    arabic = "\u0661\u0662\u0663\u0664\u0665\u0666"  # isdigit() says yes to these
    assert c2.post("/api/auth/two-factor", json={"code": arabic}).status_code == 401
    failed = db.scalars(select(LoginAttempt).where(LoginAttempt.success.is_(False))).all()
    assert len(failed) == 1


def test_two_factor_code_cannot_be_replayed(db: Session) -> None:
    c = client()
    secret, _ = setup_admin(c)
    # The code setup just used is spent, even though it's still inside its window.
    step = db.query(User).one().totp_last_step
    assert step is not None
    spent = pyotp.TOTP(secret).generate_otp(step)
    c2 = client()
    c2.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    assert c2.post("/api/auth/two-factor", json={"code": spent}).status_code == 401
    code = next_code(secret, step)
    assert c2.post("/api/auth/two-factor", json={"code": code}).status_code == 200
    # Someone who saw that code (and knows the password) can't use it again.
    c3 = client()
    c3.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    assert c3.post("/api/auth/two-factor", json={"code": code}).status_code == 401


def test_recovery_code_works_once(db: Session) -> None:
    c = client()
    _, codes = setup_admin(c)
    for expect in (200, 401):
        c2 = client()
        c2.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
        r = c2.post("/api/auth/two-factor", json={"code": codes[0]})
        assert r.status_code == expect


def test_setup_rejects_wrong_code(db: Session) -> None:
    c = client()
    start = c.post("/api/auth/totp/start").json()
    r = c.post(
        "/api/auth/setup",
        json={
            "email": "a@example.com",
            "password": PASSWORD,
            "sealed": start["sealed"],
            "code": "000000",
        },
    )
    assert r.status_code == 400
    assert c.get("/api/auth/setup").json() == {"needs_setup": True}


def test_login_lockout_after_five_failures(db: Session) -> None:
    c = client()
    setup_admin(c)
    c2 = client()
    for _ in range(5):
        r = c2.post("/api/auth/login", json={"email": "admin@example.com", "password": "wrong"})
        assert r.status_code == 401
    r = c2.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    assert r.status_code == 429


def test_two_factor_failures_count(db: Session) -> None:
    c = client()
    setup_admin(c)
    c2 = client()
    c2.post("/api/auth/login", json={"email": "admin@example.com", "password": PASSWORD})
    for _ in range(5):
        assert c2.post("/api/auth/two-factor", json={"code": "123456"}).status_code == 401
    assert c2.post("/api/auth/two-factor", json={"code": "123456"}).status_code == 429


def test_csrf_header_required(db: Session) -> None:
    from fastapi.testclient import TestClient

    from app.main import app

    bare = TestClient(app)
    r = bare.post("/api/auth/login", json={"email": "a@example.com", "password": "x"})
    assert r.status_code == 403


def test_cookie_flags(db: Session) -> None:
    c = client()
    start = c.post("/api/auth/totp/start").json()
    r = c.post(
        "/api/auth/setup",
        json={
            "email": "a@example.com",
            "password": PASSWORD,
            "sealed": start["sealed"],
            "code": pyotp.TOTP(start["secret"]).now(),
        },
    )
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/api" in cookie


def test_invite_flow(db: Session) -> None:
    c = client()
    setup_admin(c)
    link = c.post("/api/auth/invites").json()["link"]
    token = link.rsplit("/", 1)[1]
    c2 = client()
    start = c2.post("/api/auth/totp/start").json()
    body = {
        "token": token,
        "email": "friend@example.com",
        "password": PASSWORD,
        "sealed": start["sealed"],
        "code": pyotp.TOTP(start["secret"]).now(),
    }
    assert c2.post("/api/auth/invites/accept", json=body).status_code == 200
    me = c2.get("/api/auth/me").json()
    assert me["email"] == "friend@example.com" and me["is_admin"] is False
    # Used once only.
    c3 = client()
    body["email"] = "other@example.com"
    assert c3.post("/api/auth/invites/accept", json=body).status_code == 400
    # Non-admins can't invite.
    assert c2.post("/api/auth/invites").status_code == 403


def test_reset_password_with_recovery_code(db: Session) -> None:
    c = client()
    _secret, codes = setup_admin(c)
    new_pw = "brand-new-password-123"
    email = "admin@example.com"
    # a wrong recovery code is refused
    bad = c.post(
        "/api/auth/reset-password",
        json={"email": email, "recovery_code": "nope-nope-nope", "new_password": new_pw},
    )
    assert bad.status_code == 400
    # a real recovery code sets the new password
    ok = c.post(
        "/api/auth/reset-password",
        json={"email": email, "recovery_code": codes[0], "new_password": new_pw},
    )
    assert ok.status_code == 204, ok.text
    # the reset signs out every session, including whoever knew the old password
    assert c.get("/api/auth/me").status_code == 401
    # the new password passes the login step (two-factor still required after)
    assert c.post("/api/auth/login", json={"email": email, "password": new_pw}).status_code == 200
    # the recovery code is single-use: it can't reset again
    again = c.post(
        "/api/auth/reset-password",
        json={"email": email, "recovery_code": codes[0], "new_password": new_pw},
    )
    assert again.status_code == 400


def test_setup_refuses_breached_password(db: Session, monkeypatch) -> None:
    monkeypatch.setattr("app.routes.auth.is_breached", lambda _pw: True)
    c = client()
    start = c.post("/api/auth/totp/start").json()
    code = pyotp.TOTP(start["secret"]).now()
    r = c.post(
        "/api/auth/setup",
        json={
            "email": "a@b.com",
            "password": "a-fresh-passphrase",
            "sealed": start["sealed"],
            "code": code,
        },
    )
    assert r.status_code == 400 and "breach" in r.json()["detail"].lower()


def test_reset_refuses_breached_password(db: Session, monkeypatch) -> None:
    c = client()
    _secret, codes = setup_admin(c)  # setup ok: the autouse fixture marks it not breached
    monkeypatch.setattr("app.routes.auth.is_breached", lambda _pw: True)
    r = c.post(
        "/api/auth/reset-password",
        json={
            "email": "admin@example.com",
            "recovery_code": codes[0],
            "new_password": "another-fresh-pw",
        },
    )
    assert r.status_code == 400 and "breach" in r.json()["detail"].lower()


def test_new_recovery_codes_ask_again_who_you_are(db: Session) -> None:
    c = client()
    secret, old_codes = setup_admin(c)
    # A logged-in session alone isn't enough.
    assert c.post("/api/auth/recovery-codes", json={}).status_code == 422
    assert c.post("/api/auth/recovery-codes", json={"password": "wrong"}).status_code == 403
    # A recovery code isn't an authenticator code.
    assert c.post("/api/auth/recovery-codes", json={"code": old_codes[0]}).status_code == 403
    r = c.post("/api/auth/recovery-codes", json={"password": PASSWORD})
    assert r.status_code == 200
    first = r.json()["recovery_codes"]
    assert first and set(first).isdisjoint(old_codes)
    # A current authenticator code works too, once.
    db.expire_all()
    code = next_code(secret, db.query(User).one().totp_last_step)
    assert c.post("/api/auth/recovery-codes", json={"code": code}).status_code == 200
    assert c.post("/api/auth/recovery-codes", json={"code": code}).status_code == 403
    # Wrong answers count toward the lockout, like failed logins (five in 15 minutes).
    for _ in range(2):
        c.post("/api/auth/recovery-codes", json={"password": "wrong"})
    assert c.post("/api/auth/recovery-codes", json={"password": PASSWORD}).status_code == 429


def test_server_reset_gives_a_new_secret_and_codes_and_keeps_two_factor_on(db: Session) -> None:
    from urllib.parse import parse_qs, urlparse

    from app.reset_two_factor import reset

    c = client()
    old_secret, old_codes = setup_admin(c)
    user = db.scalar(select(User))
    assert user is not None
    db.add(LoginAttempt(email=user.email, ip="1.2.3.4", success=False))
    db.commit()

    uri, codes = reset(db, user.id)
    secret = parse_qs(urlparse(uri).query)["secret"][0]
    assert secret != old_secret and len(codes) == 10
    assert not db.scalars(select(LoginAttempt).where(LoginAttempt.email == user.email)).all()

    # Two-factor is still required; the old code and recovery codes no longer work, the new do.
    c2 = client()
    c2.post("/api/auth/login", json={"email": user.email, "password": PASSWORD})
    assert c2.post("/api/auth/two-factor", json={"code": old_codes[0]}).status_code == 401
    new_code = pyotp.TOTP(secret).now()
    assert c2.post("/api/auth/two-factor", json={"code": new_code}).status_code == 200
