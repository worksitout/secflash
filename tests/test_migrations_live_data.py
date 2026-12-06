"""Tests that the migrations after 0045 are safe on a database that already holds data: the schema
is built up to 0045 (what the live install runs), filled with a handful of rows as that version
wrote them, upgraded to head and taken back down. Every row must survive both ways, the new
columns must hold values the current code can read, and saved alert kinds must gain the new ones.

Uses: alembic, app.db, app.models, app.services.alerts. Used by: pytest.
"""

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Connection, Engine, select, text
from sqlalchemy.orm import Session

from app.db import get_engine, get_sessionmaker
from app.models import Alert, App, Finding, Invite, PackageLatest, Project, Scan, User
from app.services.alerts import ALL_KINDS, enabled_kinds

OLD = "0045"
NOW = datetime(2026, 11, 1, 12, tzinfo=UTC)
TABLES = (
    "users",
    "projects",
    "apps",
    "scans",
    "findings",
    "finding_events",
    "alerts",
    "invites",
    "package_latest",
    "servers",
    "settings",
)
# Alert kinds that did not exist at OLD.
NEW_KINDS = {
    "app_changed",
    "detection",
    "cloud_changed",
    "server_updates",
    "backup_stale",
    "image_update",
    "site_hijack",
    "heartbeat_missed",
    "heartbeat_back",
    "new_subdomain",
}


def _alembic() -> Config:
    root = os.path.join(os.path.dirname(__file__), "..")
    cfg = Config(os.path.join(root, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(root, "api", "migrations"))
    return cfg


def _rebuild(engine: Engine, revision: str) -> None:
    """An empty database migrated from nothing up to `revision`."""
    engine.dispose()
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public;"))
    command.upgrade(_alembic(), revision)
    engine.dispose()


@pytest.fixture
def old_database(_migrated: None) -> Iterator[Engine]:
    """The database as the live install has it. Head again afterwards, for the tests that follow."""
    engine = get_engine()
    _rebuild(engine, OLD)
    try:
        yield engine
    finally:
        _rebuild(engine, "head")


def _add(conn: Connection, table: str, **values: Any) -> int:
    columns = ", ".join(values)
    marks = ", ".join(f":{name}" for name in values)
    returning = "" if table in ("settings", "package_latest") else " RETURNING id"
    row = conn.execute(text(f"INSERT INTO {table} ({columns}) VALUES ({marks}){returning}"), values)  # noqa: S608 (fixed names)
    return int(row.scalar_one()) if returning else 0


def _app(conn: Connection, project: int, name: str, **over: Any) -> int:
    values: dict[str, Any] = {
        "name": name,
        "status": "active",
        "added_via": "dashboard",
        "allowed_ports": "[]",
        "dkim_selectors": "[]",
        "schedule_hours": 168,
        "created_at": NOW,
        "project_id": project,
        "test_login_type": "none",
        "load_max_users": 10,
        "load_seconds": 60,
        "scope_include": "",
        "scope_exclude": "",
        "repo_include": "",
        "repo_exclude": "",
    }
    return _add(conn, "apps", **{**values, **over})


def _finding(conn: Connection, app: int, scan: int, check_id: str, status: str) -> int:
    return _add(
        conn,
        "findings",
        app_id=app,
        scan_id=scan,
        fingerprint=f"{check_id}-fingerprint".ljust(64, "0")[:64],
        source="headers",
        check_id=check_id,
        category="security",
        severity="medium",
        title=f"Finding {check_id}",
        location="https://shop.example/",
        summary="",
        evidence="{}",
        fix="",
        status=status,
        ignored_reason="",
        first_seen=NOW,
        last_seen=NOW,
    )


def _fill(conn: Connection) -> dict[str, int]:
    """A small install as version OLD wrote it. Returns the ids the checks need."""
    admin = _add(
        conn,
        "users",
        email="admin@example.test",
        password_hash="x",
        totp_secret_enc="x",
        recovery_code_hashes="[]",
        is_admin=True,
        created_at=NOW,
    )
    _add(
        conn,
        "users",
        email="member@example.test",
        password_hash="x",
        totp_secret_enc="x",
        recovery_code_hashes="[]",
        is_admin=False,
        created_at=NOW,
    )
    _add(
        conn,
        "settings",
        key="alerts_enabled",
        value="app_down,new_critical,github_sync_paused",
        is_secret=False,
        updated_at=NOW,
    )
    project = _add(conn, "projects", name="Shop", created_at=NOW)
    site = _app(conn, project, "shop", url="https://shop.example", host="shop.example")
    _app(
        conn,
        project,
        "shop pr-7",
        url="https://pr-7.shop.example",
        host="pr-7.shop.example",
        parent_id=site,
    )
    repo_only = _app(conn, project, "api code", repo="acme/api")
    _app(conn, project, "old", url="https://old.example", host="old.example", status="paused")
    scan = _add(
        conn,
        "scans",
        app_id=site,
        kind="full",
        trigger="manual",
        status="done",
        progress="",
        error="",
        summary="{}",
        created_at=NOW,
    )
    _add(
        conn,
        "scans",
        app_id=repo_only,
        kind="custom",
        trigger="commit",
        status="failed",
        progress="",
        error="no token",
        summary="{}",
        created_at=NOW,
    )
    open_one = _finding(conn, site, scan, "headers.csp", "open")
    fixed_one = _finding(conn, site, scan, "headers.hsts", "fixed")
    for finding in (open_one, fixed_one):
        _add(conn, "finding_events", finding_id=finding, kind="first_seen", at=NOW)
    about_issue = _add(
        conn,
        "alerts",
        at=NOW,
        kind="new_critical",
        title="shop: No CSP",
        message="",
        delivery="{}",
        app_id=site,
        finding_id=open_one,
    )
    about_none = _add(
        conn, "alerts", at=NOW, kind="app_down", title="shop is down", message="", delivery="{}"
    )
    _add(
        conn,
        "invites",
        token_hash="a" * 64,
        created_by=admin,
        created_at=NOW,
        expires_at=NOW,
    )
    _add(conn, "package_latest", ecosystem="npm", name="react", latest="19.0.0", checked_at=NOW)
    _add(
        conn,
        "servers",
        name="box",
        host="box.example",
        ssh_port=22,
        is_local=True,
        created_at=NOW,
    )
    return {
        "admin": admin,
        "site": site,
        "open_one": open_one,
        "about_issue": about_issue,
        "about_none": about_none,
    }


def _counts(engine: Engine) -> dict[str, int]:
    with engine.connect() as conn:
        return {t: conn.execute(text(f"SELECT count(*) FROM {t}")).scalar_one() for t in TABLES}  # noqa: S608


def _columns(engine: Engine, table: str) -> set[str]:
    query = text("SELECT column_name FROM information_schema.columns WHERE table_name = :t")
    with engine.connect() as conn:
        return set(conn.execute(query, {"t": table}).scalars())


def test_data_from_the_live_version_survives_the_upgrade_and_the_way_back(
    old_database: Engine,
) -> None:
    engine = old_database
    with engine.begin() as conn:
        ids = _fill(conn)
    before = _counts(engine)
    assert before["apps"] == 4 and before["findings"] == 2

    command.upgrade(_alembic(), "head")
    engine.dispose()
    assert _counts(engine) == before
    with get_sessionmaker()() as db:
        # Every row loads through today's models, and none is hidden as trashed or archived.
        apps = {a.name: a for a in db.scalars(select(App))}
        assert set(apps) == {"shop", "shop pr-7", "api code", "old"}
        for app in apps.values():
            assert app.deleted_at is None and app.deleted_by is None and app.deleted_with is None
            assert app.archived_from is None
            assert app.drift_checks is True
            assert app.pr_review is False and app.pr_review_fail_on == "critical"
            assert app.pr_review_paused == "" and app.pr_review_last is None
            assert app.nuclei_new_release is None
            assert app.consent_reject_selector is None and app.consent_accept_selector is None
        assert apps["shop pr-7"].parent_id == ids["site"]
        assert apps["api code"].url is None and apps["api code"].repo == "acme/api"
        assert apps["old"].status == "paused"
        # Two projects: migration 0006 seeds "My apps" and the test adds one.
        assert [p.deleted_at for p in db.scalars(select(Project))] == [None, None]
        scans = list(db.scalars(select(Scan)))
        assert len(scans) == 2 and all(s.deleted_at is None and s.label is None for s in scans)
        findings = {f.check_id: f for f in db.scalars(select(Finding))}
        assert {c: f.status for c, f in findings.items()} == {
            "headers.csp": "open",
            "headers.hsts": "fixed",
        }
        for finding in findings.values():
            assert finding.assignee_id is None and finding.snoozed_until is None
            assert finding.snooze_reason == ""
        # An old alert about an issue names that one issue, so its incident can still resolve.
        alerts = {a.id: a for a in db.scalars(select(Alert))}
        assert alerts[ids["about_issue"]].finding_ids == [ids["open_one"]]
        assert alerts[ids["about_none"]].finding_ids == []
        assert all(a.user_id is None for a in alerts.values())
        assert [i.created_by for i in db.scalars(select(Invite))] == [ids["admin"]]
        assert [u.name for u in db.scalars(select(User))] == [None, None]
        assert [p.license for p in db.scalars(select(PackageLatest))] == [""]
        # The kinds someone picked stay as picked; the kinds that didn't exist then are on.
        assert enabled_kinds(db) == {"app_down", "new_critical", "github_sync_paused"} | NEW_KINDS
        assert set(ALL_KINDS) >= NEW_KINDS

    command.downgrade(_alembic(), OLD)
    engine.dispose()
    assert _counts(engine) == before
    assert not {"deleted_at", "drift_checks", "domain_token", "pr_review"} & _columns(
        engine, "apps"
    )
    assert "finding_ids" not in _columns(engine, "alerts")
    with engine.connect() as conn:
        creator = conn.execute(text("SELECT created_by FROM invites")).scalar_one()
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    assert creator == ids["admin"] and version == OLD


@pytest.mark.parametrize("saved", ["none", None])
def test_all_off_stays_off_and_never_saved_stays_all_on(db: Session, saved: str | None) -> None:
    db.commit()
    engine = get_engine()
    command.downgrade(_alembic(), OLD)
    try:
        if saved is not None:
            with engine.begin() as conn:
                _add(
                    conn,
                    "settings",
                    key="alerts_enabled",
                    value=saved,
                    is_secret=False,
                    updated_at=NOW,
                )
    finally:
        command.upgrade(_alembic(), "head")
    db.expire_all()
    # Every kind but the two that tests/conftest.py leaves off, as a new install does.
    assert enabled_kinds(db) == ({"none"} if saved else set(ALL_KINDS) - {"app_slow", "new_medium"})
