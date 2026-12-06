"""Tests for pending invites and sessions: invites list who made them, when, the expiry and the
role, Resend gives a new link and kills the old one (an expired invite too), Revoke kills it; your
sessions list browser and OS, address and last use with this one marked, one or all others can be
logged out (never someone else's), an admin logs a person out everywhere, and the activity log
names the person who did each thing (logged in or through their MCP token) and filters by them.

Uses: fastapi.testclient, pyotp, tests.helpers, tests.mcp_helpers. Used by: pytest.
"""

import json
from datetime import timedelta
from typing import Any

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Event, Invite, User, UserSession
from tests.helpers import PASSWORD, client, invite_user, setup_admin
from tests.mcp_helpers import _call

FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:131.0) Gecko/20100101 Firefox/131.0"
SAFARI = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)


def _accept(link: str, email: str) -> int:
    c = client()
    start = c.post("/api/auth/totp/start", json={"email": email}).json()
    body: dict[str, Any] = {
        "token": link.rsplit("/", 1)[1],
        "email": email,
        "password": PASSWORD,
        "sealed": start["sealed"],
        "code": pyotp.TOTP(start["secret"]).now(),
    }
    return c.post("/api/auth/invites/accept", json=body).status_code


def _login(db: Session, email: str, secret: str, agent: str) -> TestClient:
    c = client()
    c.headers["User-Agent"] = agent
    assert c.post("/api/auth/login", json={"email": email, "password": PASSWORD}).status_code == 200
    db.query(User).filter_by(email=email).update({"totp_last_step": None})
    db.commit()
    r = c.post("/api/auth/two-factor", json={"code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    return c


def test_pending_invites_resend_and_revoke(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    first = admin.post("/api/auth/invites", json={"is_admin": True}).json()["link"]
    second = admin.post("/api/auth/invites", json={}).json()["link"]
    pending = admin.get("/api/auth/invites").json()
    assert [p["is_admin"] for p in pending] == [False, True]  # newest first
    assert pending[0]["created_by_email"] == "admin@example.com"
    assert pending[0]["expired"] is False and pending[0]["expires_at"]

    # Resend: a new link; the old one dies.
    again = admin.post(f"/api/auth/invites/{pending[1]['id']}/resend").json()["link"]
    assert again != first
    assert _accept(first, "old@example.com") == 400
    assert _accept(again, "new-admin@example.com") == 200
    assert db.scalars(select(User.is_admin).where(User.email == "new-admin@example.com")).one()
    # A used invite is no longer pending.
    assert [p["id"] for p in admin.get("/api/auth/invites").json()] == [pending[0]["id"]]

    # Revoke: the link dies.
    assert admin.delete(f"/api/auth/invites/{pending[0]['id']}").status_code == 204
    assert _accept(second, "late@example.com") == 400
    assert admin.get("/api/auth/invites").json() == []


def test_an_expired_invite_is_listed_and_can_be_sent_again(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    link = admin.post("/api/auth/invites", json={}).json()["link"]
    db.query(Invite).update({"expires_at": utcnow() - timedelta(days=1)})
    db.commit()
    (row,) = admin.get("/api/auth/invites").json()
    assert row["expired"] is True
    assert _accept(link, "x@example.com") == 400
    fresh = admin.post(f"/api/auth/invites/{row['id']}/resend").json()
    assert _accept(fresh["link"], "x@example.com") == 200


def test_your_sessions(db: Session) -> None:
    c = client()
    c.headers["User-Agent"] = FIREFOX
    secret, _ = setup_admin(c)
    phone = _login(db, "admin@example.com", secret, SAFARI)
    third = _login(db, "admin@example.com", secret, FIREFOX)

    rows = c.get("/api/auth/sessions").json()
    assert len(rows) == 3
    assert rows[0]["current"] is True and sum(r["current"] for r in rows) == 1
    assert (rows[0]["browser"], rows[0]["os"]) == ("Firefox", "Windows")
    assert {(r["browser"], r["os"]) for r in rows[1:]} == {
        ("Safari", "iOS"),
        ("Firefox", "Windows"),
    }
    assert all(r["ip"] and r["last_seen_at"] for r in rows)

    # Log out one other session; not this one, not someone else's.
    phone_id = next(r["id"] for r in rows if r["browser"] == "Safari")
    assert c.delete(f"/api/auth/sessions/{rows[0]['id']}").status_code == 400
    assert c.delete(f"/api/auth/sessions/{phone_id}").status_code == 204
    assert phone.get("/api/auth/me").status_code == 401
    member, _ = invite_user(c)
    mine = member.get("/api/auth/sessions").json()[0]["id"]
    assert c.delete(f"/api/auth/sessions/{mine}").status_code == 404
    # Log out every other one.
    assert c.post("/api/auth/sessions/end-others").json() == {"ended": 1}
    assert third.get("/api/auth/me").status_code == 401
    assert c.get("/api/auth/me").status_code == 200


def test_last_seen_moves_when_the_session_is_used(db: Session) -> None:
    c = client()
    setup_admin(c)
    old = utcnow() - timedelta(hours=3)
    db.query(UserSession).update({"last_seen_at": old})
    db.commit()
    c.get("/api/apps")
    db.expire_all()
    seen = db.scalars(select(UserSession.last_seen_at)).one()
    assert seen is not None and seen > old + timedelta(hours=2)


def test_admin_logs_someone_out_everywhere(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    mid = member.get("/api/auth/me").json()["id"]
    me = admin.get("/api/auth/me").json()["id"]
    assert member.delete(f"/api/auth/users/{me}/sessions").status_code == 403
    assert admin.delete(f"/api/auth/users/{me}/sessions").status_code == 400  # use end-others
    assert admin.delete(f"/api/auth/users/{mid}/sessions").json() == {"ended": 1}
    assert member.get("/api/auth/me").status_code == 401


def test_the_log_names_the_person(db: Session, mcp_http: TestClient) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    admin.post("/api/auth/invites", json={})
    ev = db.scalar(select(Event).where(Event.kind == "invite_created"))
    assert ev is not None and ev.user_id is not None
    assert ev.user_name == f"User {ev.user_id}" and f"by User {ev.user_id}" in ev.message

    # Through a member's MCP token: the event names the member.
    app_id = admin.post("/api/apps", json={"url": "https://who.example"}).json()["id"]
    token = member.post("/api/mcp-tokens", json={"name": "M", "scope": "full"}).json()["token"]
    ok, _ = _call(mcp_http, token, "run_scan", app_id=app_id, checks=["headers"])
    assert ok
    started = db.scalar(select(Event).where(Event.kind == "scan_started"))
    mid = member.get("/api/auth/me").json()["id"]
    assert started is not None and started.actor == "mcp"
    assert started.user_name == f"User {mid}"

    # Shown by the name they have now, wherever the log is read.
    assert member.put("/api/auth/account/name", json={"name": "Sam"}).status_code == 204
    theirs = admin.get("/api/events", params={"user_id": mid}).json()
    assert theirs and {e["user_name"] for e in theirs} == {"Sam"}
    people = admin.get("/api/events/people").json()
    assert sorted(people, key=lambda p: p["id"])[-1] == {"id": mid, "name": "Sam"}
    assert all(set(p) == {"id", "name"} for p in people)
    csv = admin.get("/api/events/export", params={"format": "csv"}).text
    assert csv.splitlines()[0].startswith("id,at,kind,actor,user_name")

    # Removing the member keeps the name they were stored under on the log.
    assert admin.delete(f"/api/auth/users/{mid}").status_code == 204
    db.expire_all()
    started = db.scalar(select(Event).where(Event.kind == "scan_started"))
    assert started is not None and started.user_id is None
    assert started.user_name == f"User {mid}"


def test_no_email_is_stored_or_shown_in_the_log(db: Session, mcp_http: TestClient) -> None:
    """New rows never hold an email; rows from before names existed do, and are shown without."""
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    mid = member.get("/api/auth/me").json()["id"]
    token = admin.post("/api/mcp-tokens", json={"name": "A", "scope": "read"}).json()["token"]
    # What this version writes, across login, invites, roles, sessions and a failed login.
    admin.post("/api/auth/invites", json={})
    assert admin.patch(f"/api/auth/users/{mid}", json={"is_admin": True}).status_code == 200
    assert admin.delete(f"/api/auth/users/{mid}/sessions").status_code == 200
    bad = {"email": "member@example.com", "password": "not the password at all"}
    assert client().post("/api/auth/login", json=bad).status_code == 401
    nobody = {"email": "nobody@example.com", "password": "not the password at all"}
    assert client().post("/api/auth/login", json=nobody).status_code == 401
    db.expire_all()
    stored = list(db.scalars(select(Event)))
    assert len(stored) > 6
    assert not [e.message for e in stored if "@" in e.message or "@" in e.user_name]
    failed = [e.message for e in stored if e.kind == "login_failed"]
    assert failed == [
        f"Failed login (password) for User {mid}",
        "Failed login (password) for an email with no account",
    ]

    # Rows an older version wrote: the email as the person's name and inside the message.
    old = {"kind": "login", "actor": "user", "message": "member@example.com logged in"}
    db.add(Event(**old, user_id=mid, user_name="member@example.com"))
    db.add(Event(**{**old, "message": "gone@example.com logged in"}, user_name="gone@example.com"))
    db.commit()
    assert admin.put("/api/auth/account/name", json={"name": "Alex"}).status_code == 204
    newest = admin.get("/api/events", params={"kind": "login", "limit": 2}).json()
    assert [(e["user_name"], e["message"]) for e in newest] == [
        ("Removed user", "gone@example.com logged in"),
        (f"User {mid}", f"User {mid} logged in"),
    ]
    home = admin.get("/api/home").json()["events"]
    ok, activity = _call(mcp_http, token, "get_activity")
    assert ok
    exported = admin.get("/api/events/export", params={"format": "json"}).text
    for text in (json.dumps(home), json.dumps(activity), exported):
        assert "member@example.com" not in text and "admin@example.com" not in text
    trashed = admin.post("/api/apps", json={"url": "https://bin.example"}).json()["id"]
    assert admin.delete(f"/api/apps/{trashed}").status_code == 204
    assert [t["deleted_by_name"] for t in admin.get("/api/trash").json()] == ["Alex"]
