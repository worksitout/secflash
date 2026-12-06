"""Tests for roles (Admin and Member): every route behind the admin check refuses a member (found
by walking the app's routes, so a new admin-only route is covered without listing it), the member
limits checked inside routes (app and server settings), scans, the role picked on
an invite, and the last-admin guard.

Uses: tests.helpers, app.main (routes), app.deps.admin_user. Used by: pytest.
"""

import importlib
import pkgutil
import re
from typing import Any

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from sqlalchemy.orm import Session

import app.routes as routes_pkg
from app.deps import admin_user
from app.models import User
from tests.helpers import client, invite_user, setup_admin


def _needs_admin(dep: Dependant) -> bool:
    return dep.call is admin_user or any(_needs_admin(d) for d in dep.dependencies)


def admin_routes() -> list[tuple[str, str]]:
    """Every (method, path) whose dependencies include admin_user, from every router module."""
    out = []
    for mod in pkgutil.iter_modules(routes_pkg.__path__):
        router = getattr(importlib.import_module(f"app.routes.{mod.name}"), "router", None)
        for r in getattr(router, "routes", []):
            if isinstance(r, APIRoute) and _needs_admin(r.dependant):
                for method in sorted(r.methods - {"HEAD", "OPTIONS"}):
                    out.append((method, r.path))
    return out


def test_every_admin_only_route_refuses_a_member(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    routes = admin_routes()
    # The walk finds the routes this change locked, not only the old ones.
    paths = {p for _, p in routes}
    for expected in (
        "/api/apps/{app_id}",
        "/api/apps/{app_id}/approve",
        "/api/apps/{app_id}/pause",
        # Archive and Trash.
        "/api/apps/{app_id}/archive",
        "/api/apps/{app_id}/unarchive",
        "/api/trash",
        "/api/trash/{kind}/{item_id}/restore",
        "/api/trash/{kind}/{item_id}",
        "/api/projects/{project_id}",
        "/api/servers/{server_id}",
        "/api/scans/{scan_id}",
        "/api/auth/users/{user_id}",
        "/api/auth/invites",
        "/api/settings",
        "/api/mcp-approvals",
        # Sign in with your provider: its settings, the Test button and everyone's links.
        "/api/auth/oidc/settings",
        "/api/auth/oidc/test",
        "/api/auth/oidc/links/{user_id}",
        # Schedules: every timing, global or per app and server.
        "/api/schedules/{key}",
        "/api/schedules/uptime/apps/{app_id}",
        "/api/schedules/uptime/servers/{server_id}",
        # The metrics endpoint's token: seeing whether one exists, making and revoking it.
        "/api/settings/metrics",
        "/api/settings/metrics/token",
        # Report PDFs: the name, logo and paper size in the PDF's header.
        "/api/settings/pdf-branding",
        "/api/settings/pdf-branding/logo",
        # Cloud, Find your apps: adding what an account holds as apps.
        "/api/cloud/import",
    ):
        assert expected in paths, expected
    for method, path in routes:
        url = re.sub(r"\{[^}]+\}", "1", path)
        r = member.request(method, url, json={})
        assert r.status_code == 403, f"{method} {path} gave {r.status_code} to a member"
        # The same route lets an admin past the check (whatever it answers next).
        assert admin.request(method, url, json={}).status_code != 403, f"{method} {path}"


def _app(c: Any) -> int:
    return int(c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])


def test_member_works_issues_and_scans_but_not_shared_settings(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    app_id = _app(member)  # adding an app is open to members
    # Name, project and DKIM selectors are a member's to change...
    r = member.patch(f"/api/apps/{app_id}", json={"name": "Shop", "dkim_selectors": ["s1"]})
    assert r.status_code == 200 and r.json()["name"] == "Shop"
    # ...the schedule, scope, ports, repo, API files, load test and test login are not.
    for body in (
        {"schedule_hours": 24},
        {"scope_exclude": "/admin/*"},
        {"allowed_ports": [8443]},
        {"test_login_pass": "x"},
        {"load_max_users": 5},
        {"key_pages": ["https://shop.example/"]},
        {"name": "Shop 2", "schedule_hours": 0},
        # GitHub issues: opening issues in the app's repo with the install's token.
        {"github_issues": True},
        {"github_issues_min_severity": "medium"},
        {"issue_tracker": "linear"},
        # Pull request reviews: writing to the app's repo with the install's token.
        {"pr_review": True},
        {"pr_review_fail_on": "medium"},
        # The consent banner's buttons: they decide what the page visit clicks.
        {"consent_reject_selector": "#no"},
        {"consent_accept_selector": "#yes"},
    ):
        r = member.patch(f"/api/apps/{app_id}", json=body)
        assert r.status_code == 403, body
        assert "admins only" in r.json()["detail"]
    assert admin.patch(f"/api/apps/{app_id}", json={"schedule_hours": 24}).status_code == 200
    r = admin.patch(f"/api/apps/{app_id}", json={"consent_reject_selector": " #no "})
    assert r.status_code == 200 and r.json()["consent_reject_selector"] == "#no"

    # Servers: a member names one, an admin sets its port and schedule.
    sid = member.post("/api/servers", json={"name": "box", "host": "box.example.com"}).json()["id"]
    assert member.patch(f"/api/servers/{sid}", json={"name": "Box"}).status_code == 200
    assert member.patch(f"/api/servers/{sid}", json={"schedule_hours": 0}).status_code == 403
    assert admin.patch(f"/api/servers/{sid}", json={"schedule_hours": 0}).status_code == 200


def test_member_cancels_and_retries_scans_but_never_deletes(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    app_id = _app(admin)
    mine = member.post("/api/scans", json={"app_id": app_id, "kind": "headers"}).json()
    theirs = admin.post("/api/scans", json={"app_id": app_id, "kind": "headers"}).json()
    member_id = db.query(User).filter_by(email="member@example.com").one().id
    # The scan names who started it.
    assert mine["started_by"] == member_id and theirs["started_by"] != member_id

    # A member cancels and retries any scan, the admin's too (owner decision 2026-10-17).
    assert member.post(f"/api/scans/{theirs['id']}/cancel").status_code == 200
    assert member.post(f"/api/scans/{mine['id']}/cancel").status_code == 200
    assert member.post(f"/api/scans/{theirs['id']}/retry").status_code == 201
    # Deleting a scan is admin only.
    assert member.delete(f"/api/scans/{mine['id']}").status_code == 403
    assert admin.delete(f"/api/scans/{mine['id']}").status_code == 204


def test_invite_picks_the_role(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    second, _ = invite_user(admin, "second@example.com", is_admin=True)
    assert second.get("/api/auth/me").json()["is_admin"] is True
    member, _ = invite_user(admin, "m@example.com")
    assert member.get("/api/auth/me").json()["is_admin"] is False
    # The second admin can invite and manage users like the first.
    assert second.post("/api/auth/invites", json={}).status_code == 200


def test_any_admin_promotes_and_demotes_but_never_the_last(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    me = admin.get("/api/auth/me").json()
    mid = member.get("/api/auth/me").json()["id"]

    # The only admin can't be made a member, by themselves or anyone.
    r = admin.patch(f"/api/auth/users/{me['id']}", json={"is_admin": False})
    assert r.status_code == 409 and "last admin" in r.json()["detail"]
    # A member can't promote themselves.
    assert member.patch(f"/api/auth/users/{mid}", json={"is_admin": True}).status_code == 403

    assert admin.patch(f"/api/auth/users/{mid}", json={"is_admin": True}).json()["is_admin"]
    # Now there are two: the new admin may demote the first...
    r = member.patch(f"/api/auth/users/{me['id']}", json={"is_admin": False})
    assert r.status_code == 200 and r.json()["is_admin"] is False
    # ...who can no longer manage users, and the one admin left can't be demoted or removed.
    assert admin.get("/api/auth/users").status_code == 403
    assert member.patch(f"/api/auth/users/{mid}", json={"is_admin": False}).status_code == 409
    assert member.delete(f"/api/auth/users/{mid}").status_code == 400  # yourself
    # Removing a member (the old admin) works; the last admin stays.
    assert member.delete(f"/api/auth/users/{me['id']}").status_code == 204
    assert db.query(User).filter_by(is_admin=True).count() == 1


def test_last_admin_cant_be_removed_by_another_admin_race(db: Session) -> None:
    """Two admins: each may remove the other once, but never both (one admin always stays)."""
    a = client()
    setup_admin(a)
    b, _ = invite_user(a, "b@example.com", is_admin=True)
    a_id = a.get("/api/auth/me").json()["id"]
    b_id = b.get("/api/auth/me").json()["id"]
    assert a.patch(f"/api/auth/users/{b_id}", json={"is_admin": False}).status_code == 200
    # b is a member now and can't touch a.
    assert b.patch(f"/api/auth/users/{a_id}", json={"is_admin": False}).status_code == 403
    assert db.query(User).filter_by(is_admin=True).count() == 1
