"""Test helpers: an API client with the CSRF header, a logged-in admin, an invited member (or
second admin), the next 2FA code.

Uses: fastapi.testclient, pyotp. Used by: API tests.
"""

import pyotp
from fastapi.testclient import TestClient

from app.main import app

PASSWORD = "correct horse battery"


def client() -> TestClient:
    return TestClient(app, headers={"X-SecFlash": "1"})


def next_code(secret: str, last_step: int | None) -> str:
    """The code for the step after the last one used (setup spends the current one; codes can't
    be replayed, and the server accepts one step either side of now)."""
    assert last_step is not None
    return str(pyotp.TOTP(secret).generate_otp(last_step + 1))


def setup_admin(c: TestClient, email: str = "admin@example.com") -> tuple[str, list[str]]:
    """Runs first-run setup. Returns (totp secret, recovery codes). Leaves c logged in."""
    start = c.post("/api/auth/totp/start", json={"email": email}).json()
    assert email.split("@")[0] in start["otpauth_uri"]
    code = pyotp.TOTP(start["secret"]).now()
    r = c.post(
        "/api/auth/setup",
        json={"email": email, "password": PASSWORD, "sealed": start["sealed"], "code": code},
    )
    assert r.status_code == 200, r.text
    return start["secret"], r.json()["recovery_codes"]


def invite_user(
    admin: TestClient, email: str = "member@example.com", *, is_admin: bool = False
) -> tuple[TestClient, str]:
    """An admin invites someone, who accepts. Returns (their logged-in client, totp secret)."""
    link = admin.post("/api/auth/invites", json={"is_admin": is_admin}).json()["link"]
    c = client()
    start = c.post("/api/auth/totp/start", json={"email": email}).json()
    r = c.post(
        "/api/auth/invites/accept",
        json={
            "token": link.rsplit("/", 1)[1],
            "email": email,
            "password": PASSWORD,
            "sealed": start["sealed"],
            "code": pyotp.TOTP(start["secret"]).now(),
        },
    )
    assert r.status_code == 200, r.text
    return c, start["secret"]
