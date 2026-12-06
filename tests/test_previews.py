"""Tests for preview apps: the host pattern rules (good and bad patterns, `*` never crossing a dot,
the shared-suffix refusal), saving patterns (admins only, never over MCP), making a preview in the
dashboard (members only from a pattern, settings copied with pages moved, no schedule, reuse) and
over MCP (run_scan with a matching preview_url starts; any other address waits as pending),
compared with the parent, the daily expiry, Keep 7 more days, and what previews are left out of
(Home, counts, Gatus, schedules, alerts unless a rule picks them).

Uses: tests.helpers, tests.mcp_helpers (MCP call helpers), app.models, app.services, worker.
Used by: pytest.
"""

import json
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, ChannelRule, Finding, Job, Scan
from app.services.channel_rules import decide
from app.services.findings import record_results
from app.services.preview_compare import parent_compare, where
from core.findings import Category, FindingIn, Severity
from core.preview_patterns import PatternInvalid, clean, first_match, matches
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _token
from worker.jobs.uptime import sync_gatus_config
from worker.main import queue_due_scans
from worker.maintenance import prune_old_data

PATTERN = "shop-*.vercel.app"


# --- patterns --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,stored",
    [
        ("myapp-*.vercel.app", "myapp-*.vercel.app"),
        ("pr-*.staging.example.com", "pr-*.staging.example.com"),
        ("https://PR-*.Example.com/", "pr-*.example.com"),
        ("*-preview.example.com", "*-preview.example.com"),
        ("staging.example.com", "staging.example.com"),
    ],
)
def test_good_patterns(raw: str, stored: str) -> None:
    assert clean(raw) == stored


@pytest.mark.parametrize(
    "raw",
    [
        "*",
        "*.*",
        "*.vercel.app",  # every Vercel project
        "*.example.com",  # the label holding * needs a fixed character
        "a-*.com",  # only a top-level domain after the * label
        "pr-*-*.example.com",  # one * at most
        "pr-*.example.com:8443",
        "pr_*.example.com",
        "example",
        "",
    ],
)
def test_bad_patterns(raw: str) -> None:
    with pytest.raises(PatternInvalid):
        clean(raw)


def test_shared_suffix_refusal_says_why() -> None:
    with pytest.raises(PatternInvalid, match="vercel.app"):
        clean("*.vercel.app")


def test_star_stays_in_one_label() -> None:
    assert matches("shop-git-main-team.vercel.app", PATTERN)
    assert matches("SHOP-pr-12.vercel.app.", PATTERN)
    assert not matches("shop-a.b.vercel.app", PATTERN)  # * never crosses a dot
    assert not matches("shop-a.vercel.app.evil.test", PATTERN)
    assert not matches("evil.shop-a.vercel.app", PATTERN)
    assert not matches("shop-.vercel.app", PATTERN)  # * is one or more characters
    assert not matches("myshop-a.vercel.app", PATTERN)
    assert first_match("pr-3.staging.example.com", ["x-*.example.com", "pr-*.staging.example.com"])
    # A pattern saved before a rule changed never matches.
    assert first_match("a.vercel.app", ["*.vercel.app"]) is None


def test_where_ignores_the_host() -> None:
    assert (
        where("https://pr-1.example.com/login?x=1#zap-1", "pr-1.example.com") == "/login?x=1#zap-1"
    )
    assert where("https://shop.example", "shop.example") == "/"
    assert where("shop.example", "shop.example") == "{host}"


# --- the dashboard ---------------------------------------------------------------------------


def _parent(admin: TestClient, db: Session) -> int:
    app_id = int(admin.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    r = admin.patch(
        f"/api/apps/{app_id}",
        json={
            "preview_patterns": [PATTERN],
            "preview_days": 5,
            "key_pages": ["https://shop.example/", "https://shop.example/pricing"],
            "schedule_hours": 24,
            "scope_exclude": "/admin/*",
            "test_login_pass": "pw",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["preview_patterns"] == [PATTERN] and r.json()["preview_days"] == 5
    return app_id


def test_patterns_are_admin_only_and_checked(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    app_id = _parent(admin, db)
    r = member.patch(f"/api/apps/{app_id}", json={"preview_patterns": ["x-*.example.com"]})
    assert r.status_code == 403
    r = admin.patch(f"/api/apps/{app_id}", json={"preview_patterns": ["*.vercel.app"]})
    assert r.status_code == 422 and "vercel.app" in r.text
    assert admin.patch(f"/api/apps/{app_id}", json={"preview_days": 31}).status_code == 422


def test_member_makes_a_preview_from_a_pattern(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    parent_id = _parent(admin, db)
    r = member.post(
        f"/api/apps/{parent_id}/previews", json={"url": "https://shop-pr-12.vercel.app"}
    )
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["parent_id"] == parent_id and out["status"] == "active"
    assert out["schedule_hours"] == 0
    db.expire_all()
    preview = db.get(App, out["id"])
    parent = db.get(App, parent_id)
    assert preview is not None and parent is not None
    assert [p.url for p in preview.pages] == [
        "https://shop-pr-12.vercel.app/",
        "https://shop-pr-12.vercel.app/pricing",
    ]
    assert preview.scope_exclude == "/admin/*"
    assert preview.test_login_pass_enc == parent.test_login_pass_enc
    assert preview.preview_patterns == []
    assert preview.expires_at is not None
    left = preview.expires_at - utcnow()
    assert timedelta(days=4, hours=23) < left <= timedelta(days=5)
    # Same address again: reused, not a second app.
    again = member.post(
        f"/api/apps/{parent_id}/previews", json={"url": "https://shop-pr-12.vercel.app/x"}
    )
    assert again.status_code == 200 and again.json()["id"] == out["id"]
    # Outside the patterns: a member is refused, an admin may.
    r = member.post(f"/api/apps/{parent_id}/previews", json={"url": "https://other.vercel.app"})
    assert r.status_code == 403 and "pattern" in r.text
    r = admin.post(f"/api/apps/{parent_id}/previews", json={"url": "https://qa.shop.example"})
    assert r.status_code == 201
    # A preview has no previews of its own, and the guard still decides.
    r = admin.post(f"/api/apps/{out['id']}/previews", json={"url": "https://shop-x.vercel.app"})
    assert r.status_code == 422
    r = admin.post(f"/api/apps/{parent_id}/previews", json={"url": "http://127.0.0.1"})
    assert r.status_code == 422


def test_previews_are_left_out_of_home_counts_gatus_and_schedules(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = client()
    setup_admin(admin)
    parent_id = _parent(admin, db)
    pid = admin.post(
        f"/api/apps/{parent_id}/previews", json={"url": "https://shop-a.vercel.app"}
    ).json()["id"]
    home = admin.get("/api/home").json()
    assert [a["app"]["id"] for a in home["apps"]] == [parent_id]
    assert admin.get("/api/projects").json()[0]["app_count"] == 1
    # Both apps are in the list the Apps page groups.
    assert {a["id"] for a in admin.get("/api/apps").json()} == {parent_id, pid}
    monkeypatch.setattr("worker.jobs.uptime.check_url_resolved", lambda *a, **k: [])
    out = tmp_path / "gatus.json"
    assert sync_gatus_config(db, str(out))
    urls = [e["url"] for e in json.loads(out.read_text(encoding="utf-8"))["endpoints"]]
    assert "https://shop.example/" in urls and not any("shop-a" in u for u in urls)
    # Even scanned long ago with a schedule, a preview isn't queued.
    preview = db.get(App, pid)
    assert preview is not None
    preview.schedule_hours = 24
    preview.last_scan_at = utcnow() - timedelta(days=3)
    parent = db.get(App, parent_id)
    assert parent is not None
    parent.last_scan_at = utcnow()
    db.commit()
    queue_due_scans(db)
    assert not db.scalars(select(Scan).where(Scan.app_id == pid)).all()


def test_expired_previews_go_and_keep_extends(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    other, _ = invite_user(admin, "other@example.com")
    parent_id = _parent(admin, db)
    pid = member.post(
        f"/api/apps/{parent_id}/previews", json={"url": "https://shop-b.vercel.app"}
    ).json()["id"]
    # Someone else's preview can't be kept by a member; its maker and admins can.
    assert other.post(f"/api/apps/{pid}/keep").status_code == 403
    before = db.get(App, pid)
    assert before is not None and before.expires_at is not None
    first = before.expires_at
    r = member.post(f"/api/apps/{pid}/keep")
    assert r.status_code == 200
    db.expire_all()
    kept = db.get(App, pid)
    assert kept is not None and kept.expires_at is not None
    assert kept.expires_at - first == timedelta(days=7)
    assert admin.post(f"/api/apps/{parent_id}/keep").status_code == 400  # not a preview
    db.add(
        Finding(
            app_id=pid,
            fingerprint="fp-prev-1",
            source="headers",
            check_id="headers.csp",
            category="security",
            severity="medium",
            title="No CSP",
            location="https://shop-b.vercel.app/",
        )
    )
    db.add(Scan(app_id=pid, kind="full", trigger="manual", status="done"))
    kept.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()
    removed = prune_old_data(db)
    assert removed.get("preview_apps") == 1
    db.expire_all()
    assert db.get(App, pid) is None and db.get(App, parent_id) is not None
    assert not db.scalars(select(Finding).where(Finding.app_id == pid)).all()


def test_deleting_the_parent_deletes_its_previews(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    parent_id = _parent(admin, db)
    pid = admin.post(
        f"/api/apps/{parent_id}/previews", json={"url": "https://shop-c.vercel.app"}
    ).json()["id"]
    assert admin.delete(f"/api/apps/{parent_id}").status_code == 204
    db.expire_all()
    assert db.get(App, pid) is None


def test_preview_alerts_go_only_where_a_rule_picks_them(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    parent_id = _parent(admin, db)
    pid = admin.post(
        f"/api/apps/{parent_id}/previews", json={"url": "https://shop-d.vercel.app"}
    ).json()["id"]
    now = utcnow()
    a_parent = Alert(app_id=parent_id, kind="new_critical", title="x", severity="critical")
    a_preview = Alert(app_id=pid, kind="new_critical", title="x", severity="critical")
    db.add_all([a_parent, a_preview])
    db.flush()
    assert decide(db, a_parent, "email", now).action == "send"
    assert decide(db, a_preview, "email", now).action == "skip"  # the default rule: all apps
    db.add(ChannelRule(channel="ntfy", all_apps=False, app_ids=[pid], rate_minutes=0))
    db.flush()
    assert decide(db, a_preview, "ntfy", now).action == "send"


# --- compare with the parent -----------------------------------------------------------------


def _issues(db: Session, app: App, items: list[tuple[str, Severity, str]]) -> None:
    scan = Scan(app_id=app.id, kind="full", trigger="manual", status="done", started_at=utcnow())
    db.add(scan)
    db.flush()
    record_results(
        db,
        app,
        "headers",
        [
            FindingIn(
                check_id=check,
                category=Category.security,
                severity=sev,
                title=check,
                location=app.url + path,
            )
            for check, sev, path in items
        ],
        scan=scan,
    )
    scan.finished_at = utcnow()
    db.commit()


def test_compare_with_parent(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    parent_id = _parent(admin, db)
    pid = admin.post(
        f"/api/apps/{parent_id}/previews", json={"url": "https://shop-e.vercel.app"}
    ).json()["id"]
    parent, preview = db.get(App, parent_id), db.get(App, pid)
    assert parent is not None and preview is not None
    # Before the parent has a report, every preview issue counts as new (CI fails safe).
    _issues(db, preview, [("headers.csp", Severity.medium, "/")])
    early = parent_compare(db, preview)
    assert early is not None and not early["parent_scanned"]
    assert early["new_vs_parent_counts"]["medium"] == 1
    _issues(
        db,
        parent,
        [("headers.csp", Severity.medium, "/"), ("headers.hsts", Severity.medium, "/")],
    )
    _issues(
        db,
        preview,
        [("headers.csp", Severity.medium, "/"), ("headers.cookie", Severity.critical, "/login")],
    )
    out = parent_compare(db, preview)
    assert out is not None and out["parent_scanned"] and out["parent_id"] == parent_id
    assert [i["check_id"] for i in out["new_vs_parent"]] == ["headers.cookie"]
    assert out["new_vs_parent_counts"] == {"critical": 1, "medium": 0, "info": 0}
    assert [i["check_id"] for i in out["only_on_parent"]] == ["headers.hsts"]
    assert parent_compare(db, parent) is None
    newest = db.scalars(select(Scan).where(Scan.app_id == pid).order_by(Scan.id.desc())).first()
    assert newest is not None
    report = admin.get(f"/api/reports/{newest.id}").json()
    assert report["parent_compare"]["new_vs_parent_counts"]["critical"] == 1


# --- MCP -------------------------------------------------------------------------------------


def test_mcp_run_scan_with_a_matching_preview_url_starts(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    parent_id = _parent(c, db)
    ok, out = _call(
        mcp_http, token, "run_scan", app_id=parent_id, preview_url="https://shop-pr-7.vercel.app"
    )
    assert ok, out
    assert out["preview_status"] == "active" and not out["reused"]
    scan = db.get(Scan, out["scan_id"])
    assert scan is not None and scan.app_id == out["preview_app_id"] and scan.trigger == "mcp"
    jobs = {j.kind for j in db.scalars(select(Job).where(Job.scan_id == scan.id))}
    assert jobs == {"headers", "tls", "email_dns"}
    # The same address again reuses the preview.
    ok, again = _call(
        mcp_http, token, "run_scan", app_id=parent_id, preview_url="https://shop-pr-7.vercel.app"
    )
    assert ok and again["reused"] and again["preview_app_id"] == out["preview_app_id"]
    # get_apps lists it under its parent, not as an app of its own.
    ok, apps = _call(mcp_http, token, "get_apps")
    assert ok and [a["id"] for a in apps["apps"]] == [parent_id]
    assert apps["apps"][0]["previews"][0]["id"] == out["preview_app_id"]
    # Attack-style checks stay impossible over MCP, previews included.
    ok, msg = _call(
        mcp_http,
        token,
        "run_scan",
        app_id=parent_id,
        preview_url="https://shop-pr-7.vercel.app",
        checks=["zap_full"],
    )
    assert not ok and "Unknown checks" in msg


def test_mcp_preview_outside_the_patterns_waits(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    parent_id = _parent(c, db)
    ok, out = _call(
        mcp_http, token, "run_scan", app_id=parent_id, preview_url="https://evil.example"
    )
    assert ok, out
    assert out["status"] == "pending" and "scan_id" not in out
    preview = db.get(App, out["preview_app_id"])
    assert preview is not None and preview.status == "pending" and preview.parent_id == parent_id
    assert not db.scalars(select(Scan).where(Scan.app_id == preview.id)).all()
    # Without preview_url, run_scan works as before.
    ok, plain = _call(mcp_http, token, "run_scan", app_id=parent_id)
    assert ok and db.get(Scan, plain["scan_id"]) is not None
    # The guard still decides for a preview address.
    ok, msg = _call(mcp_http, token, "run_scan", app_id=parent_id, preview_url="http://10.0.0.1")
    assert not ok and "preview" in msg


def test_mcp_preview_on_a_port_nobody_allowed_waits(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    parent_id = _parent(c, db)
    url = "https://shop-pr-7.vercel.app:2375"
    ok, out = _call(mcp_http, token, "run_scan", app_id=parent_id, preview_url=url)
    assert ok, out
    assert out["status"] == "pending" and "scan_id" not in out
    assert "2375" in out["note"]
    preview = db.get(App, out["preview_app_id"])
    assert preview is not None and preview.status == "pending"
    assert not db.scalars(select(Scan).where(Scan.app_id == preview.id)).all()


def test_mcp_preview_on_a_port_the_parent_has_starts(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    parent_id = _parent(c, db)
    db.get_one(App, parent_id).allowed_ports = [8443]
    db.commit()
    url = "https://shop-pr-7.vercel.app:8443"
    ok, out = _call(mcp_http, token, "run_scan", app_id=parent_id, preview_url=url)
    assert ok, out
    assert out["preview_status"] == "active" and "scan_id" in out


def test_a_default_port_written_out_is_no_port_at_all(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    parent_id = _parent(c, db)
    url = "https://shop-pr-7.vercel.app:443"
    ok, out = _call(mcp_http, token, "run_scan", app_id=parent_id, preview_url=url)
    assert ok and out["preview_status"] == "active"


def test_a_member_cant_pick_a_port_nobody_allowed(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    parent_id = _parent(admin, db)
    url = "https://shop-pr-7.vercel.app:2375"
    r = member.post(f"/api/apps/{parent_id}/previews", json={"url": url})
    assert r.status_code == 403 and "2375" in r.text
    assert admin.post(f"/api/apps/{parent_id}/previews", json={"url": url}).status_code == 201


def test_mcp_can_never_set_preview_patterns(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("full")
    parent_id = _parent(c, db)
    ok, msg = _call(
        mcp_http, token, "update_app_settings", app_id=parent_id, preview_patterns=["a-*.b.com"]
    )
    assert not ok
    db.expire_all()
    parent = db.get(App, parent_id)
    assert parent is not None and parent.preview_patterns == [PATTERN]
