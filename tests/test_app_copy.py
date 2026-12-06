"""Tests for Duplicate app (POST /api/apps/:id/duplicate): an admin's copy takes the settings (pages
moved to the new address, others dropped; scope, repo, test login still encrypted, schedule, load
test, channel rules), never the data (issues, scans); a member's copy takes only what a member may
change and names the rest; the new address goes through the SSRF guard.

Uses: tests.helpers, app.models. Used by: pytest.
"""

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, ChannelRule, Finding, Scan
from app.security.crypto import encrypt
from app.services.app_copy import repoint
from tests.helpers import client, invite_user, setup_admin


def _source(db: Session, admin: TestClient) -> int:
    app_id = int(admin.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    r = admin.patch(
        f"/api/apps/{app_id}",
        json={
            "schedule_hours": 24,
            "allowed_ports": [8443],
            "dkim_selectors": ["s1"],
            "key_pages": ["https://shop.example/", "https://shop.example/pricing?x=1"],
            "scope_exclude": "/admin/*",
            "graphql_url": "/graphql",
            "openapi_path": "docs/openapi.yaml",
            "test_login_url": "https://shop.example/login",
            "test_login_user": "tester",
            "test_login_pass": "s3cret-pass",
            "load_max_users": 20,
            "load_seconds": 30,
        },
    )
    assert r.status_code == 200, r.text
    app = db.get(App, app_id)
    assert app is not None
    app.repo, app.repo_branch, app.repo_last_sha = "me/shop", "main", "abc123"
    db.add(ChannelRule(channel="email", all_apps=False, app_ids=[app_id], rate_minutes=0))
    db.add(ChannelRule(channel="ntfy", all_apps=False, app_ids=[999], rate_minutes=0))
    db.add(
        Finding(
            app_id=app_id,
            fingerprint="fp-copy-1",
            source="headers",
            check_id="headers.csp",
            category="security",
            severity="medium",
            title="No CSP",
            location="https://shop.example/",
        )
    )
    db.add(Scan(app_id=app_id, kind="full", trigger="manual", status="done"))
    db.commit()
    return app_id


def test_repoint_moves_only_urls_on_the_old_origin() -> None:
    old, new = "https://shop.example", "https://staging.shop.example"
    assert repoint("https://shop.example/a?b=1", old, new) == new + "/a?b=1"
    assert repoint("https://shop.example", old, new) == new
    assert repoint("https://shop.example.evil.test/a", old, new) is None
    assert repoint("https://cdn.example/a", old, new) is None


def test_admin_copy_takes_settings_not_data(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    src_id = _source(db, admin)
    r = admin.post(f"/api/apps/{src_id}/duplicate", json={"url": "https://staging.shop.example"})
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["name"] == "shop.example (copy)"
    assert out["not_copied"] == []
    assert out["open_issues"] == {"critical": 0, "medium": 0, "info": 0}
    db.expire_all()
    src, dst = db.get(App, src_id), db.get(App, out["id"])
    assert src is not None and dst is not None
    assert dst.project_id == src.project_id and dst.status == "active"
    assert [p.url for p in dst.pages] == [
        "https://staging.shop.example/",
        "https://staging.shop.example/pricing?x=1",
    ]
    assert dst.schedule_hours == 24 and dst.allowed_ports == [8443]
    assert dst.scope_exclude == "/admin/*" and dst.dkim_selectors == ["s1"]
    assert dst.graphql_url == "https://staging.shop.example/graphql"
    assert dst.openapi_path == "docs/openapi.yaml"
    assert dst.test_login_url == "https://staging.shop.example/login"
    # The password is copied encrypted, the same ciphertext, never decrypted on the way.
    assert dst.test_login_pass_enc == src.test_login_pass_enc and dst.test_login_pass_enc
    assert dst.repo == "me/shop" and dst.repo_branch == "main" and dst.repo_last_sha is None
    assert (dst.load_max_users, dst.load_seconds) == (20, 30)
    # Issues and scans stay with the old app.
    assert not db.scalars(select(Finding).where(Finding.app_id == dst.id)).all()
    assert not db.scalars(select(Scan).where(Scan.app_id == dst.id)).all()
    # The channel rule that picked the old app picks the copy; the other rule is untouched.
    email = db.get(ChannelRule, "email")
    ntfy = db.get(ChannelRule, "ntfy")
    assert email is not None and sorted(email.app_ids) == sorted([src_id, dst.id])
    assert ntfy is not None and ntfy.app_ids == [999]
    # The password is never in the answer.
    assert "s3cret" not in r.text and "test_login_pass_enc" not in r.text


def test_member_copy_takes_only_member_fields(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    src_id = _source(db, admin)
    r = member.post(
        f"/api/apps/{src_id}/duplicate",
        json={"url": "https://copy.shop.example", "name": "Shop staging"},
    )
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["name"] == "Shop staging"
    assert "test login" in out["not_copied"] and "pages to scan" in out["not_copied"]
    db.expire_all()
    dst = db.get(App, out["id"])
    assert dst is not None
    assert dst.dkim_selectors == ["s1"]
    assert dst.test_login_pass_enc is None and dst.repo is None
    assert dst.schedule_hours == 168 and dst.scope_exclude == ""
    assert [p.url for p in dst.pages] == ["https://copy.shop.example/"]
    email = db.get(ChannelRule, "email")
    assert email is not None and email.app_ids == [src_id]


def test_copy_address_goes_through_the_guard(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    src_id = _source(db, admin)
    for url in ("http://127.0.0.1", "http://169.254.169.254", "ftp://shop.example", "http://db"):
        r = admin.post(f"/api/apps/{src_id}/duplicate", json={"url": url})
        assert r.status_code == 422, (url, r.text)
    # The same address as an app that exists is refused.
    r = admin.post(f"/api/apps/{src_id}/duplicate", json={"url": "https://shop.example"})
    assert r.status_code == 409
    r = admin.post("/api/apps/999/duplicate", json={"url": "https://x.example"})
    assert r.status_code == 404


def test_copy_encrypted_value_is_not_reencrypted(db: Session) -> None:
    """A stored ciphertext is copied byte for byte (Fernet would give a new one on re-encrypt)."""
    admin = client()
    setup_admin(admin)
    app_id = int(admin.post("/api/apps", json={"url": "https://a.example"}).json()["id"])
    app = db.get(App, app_id)
    assert app is not None
    app.test_login_pass_enc = encrypt("pw")
    db.commit()
    enc = app.test_login_pass_enc
    new_id = admin.post(f"/api/apps/{app_id}/duplicate", json={"url": "https://b.example"}).json()[
        "id"
    ]
    db.expire_all()
    copy = db.get(App, new_id)
    assert copy is not None and copy.test_login_pass_enc == enc
