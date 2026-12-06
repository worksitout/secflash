"""Tests for the Threats answers: logged-in users only, filter by state, ranking, what each row
says, the summary with a failed feed, project filter, the fix text per ecosystem, get_threats and
digest.
Uses: app.services (threats, digest_content), tests.helpers, tests.threat_fakes. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Project, Server, ThreatFeed, ThreatMatch
from app.services import digest_content
from app.services.mcp_permissions import READ_TOOLS
from app.services.threats import fix_text
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call
from tests.threat_fakes import add_app, add_threat

NOW = datetime(2026, 11, 6, 12, tzinfo=UTC)


def match(db: Session, threat_id: int, source_id: int, **over: Any) -> ThreatMatch:
    fields: dict[str, Any] = {
        "threat_id": threat_id,
        "source_type": "app_sbom",
        "source_id": source_id,
        "ecosystem": "npm",
        "name": "lodash",
        "version": "4.17.20",
        "exposure": "shipped",
        "state": "affects",
        "fixed_version": "4.17.21",
        "first_seen_at": utcnow() - timedelta(days=3),
    }
    row = ThreatMatch(**{**fields, **over})
    db.add(row)
    db.commit()
    return row


def admin() -> TestClient:
    c = client()
    setup_admin(c)
    return c


def test_threats_need_a_login(db: Session) -> None:
    assert client().get("/api/threats").status_code == 401
    assert client().get("/api/threats/summary").status_code == 401


def test_a_member_can_read_them(db: Session) -> None:
    c = admin()
    member, _ = invite_user(c)
    assert member.get("/api/threats").status_code == 200


def test_a_row_says_whats_affected_what_to_run_and_since_when(db: Session) -> None:
    c = admin()
    app = add_app(db)
    threat = add_threat(db, severity="high", cves=["CVE-2026-1000"], epss=0.41)
    match(db, threat.id, app.id)
    item = c.get("/api/threats").json()["items"][0]
    assert item["ref"] == "GHSA-aaaa-bbbb-cccc" and item["state"] == "affects"
    assert item["code"] == "SF-THR-101"
    assert item["epss_percent"] == 41.0
    assert item["link"] == "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"
    assert item["no_fix"] is False and item["exposed_since"]
    m = item["matches"][0]
    assert (m["name"], m["version"], m["fixed_version"]) == ("lodash", "4.17.20", "4.17.21")
    assert m["source_name"] == "shop" and m["href"] == f"/apps/{app.id}/overview"
    assert m["fix"] == "npm install lodash@4.17.21"


def test_the_list_ranks_exploited_then_epss_then_severity_then_exposure(db: Session) -> None:
    c = admin()
    app = add_app(db)
    for ref, over, exposure in (
        ("a-low", {"severity": "low"}, "shipped"),
        ("b-critical-dev", {"severity": "critical"}, "dev"),
        ("c-critical-shipped", {"severity": "critical"}, "shipped"),
        ("d-epss", {"severity": "low", "epss": 0.5}, "dev"),
        ("e-exploited", {"severity": "low", "exploited": True}, "dev"),
    ):
        match(db, add_threat(db, ref, **over).id, app.id, exposure=exposure)
    refs = [i["ref"] for i in c.get("/api/threats").json()["items"]]
    assert refs == ["e-exploited", "d-epss", "c-critical-shipped", "b-critical-dev", "a-low"]


def test_filter_by_state_and_each_state_counted(db: Session) -> None:
    c = admin()
    app = add_app(db)
    match(db, add_threat(db, "affects").id, app.id)
    match(db, add_threat(db, "maybe").id, app.id, state="may_affect", fixed_version="")
    match(db, add_threat(db, "closed").id, app.id, state="fixed", fixed_at=utcnow())
    add_threat(db, "watching", serious=True)
    add_threat(db, "not-serious")  # no match and not serious: shown nowhere
    get = lambda q: [i["ref"] for i in c.get(f"/api/threats{q}").json()["items"]]  # noqa: E731
    assert get("?state=watching") == ["watching"]
    assert get("?state=fixed") == ["closed"]
    assert sorted(get("?state=affects&state=may_affect")) == ["affects", "maybe"]
    assert c.get("/api/threats?state=nonsense").status_code == 422
    s = c.get("/api/threats/summary").json()
    assert (s["affects"], s["may_affect"], s["fixed"], s["watching"]) == (1, 1, 1, 1)


def test_fixed_rows_show_how_long_it_took(db: Session) -> None:
    c = admin()
    app = add_app(db)
    seen = utcnow() - timedelta(days=5)
    closed = seen + timedelta(days=2)
    threat = add_threat(db)
    match(db, threat.id, app.id, state="fixed", first_seen_at=seen, fixed_at=closed)
    item = c.get("/api/threats?state=fixed").json()["items"][0]
    m = item["matches"][0]
    took = datetime.fromisoformat(m["fixed_at"]) - datetime.fromisoformat(m["first_seen_at"])
    assert took == timedelta(days=2)


def test_the_summary_counts_exploited_no_fix_and_shows_a_failed_feed(db: Session) -> None:
    c = admin()
    app = add_app(db)
    match(db, add_threat(db, "x", exploited=True).id, app.id)
    match(db, add_threat(db, "y").id, app.id, fixed_version="")
    match(db, add_threat(db, "mal", kind="malicious").id, app.id, fixed_version="")
    db.add(ThreatFeed(name="sync", checked_at=NOW))
    db.add(ThreatFeed(name="osv:npm", status="failed", error="HTTP 503", checked_at=NOW))
    db.commit()
    s = c.get("/api/threats/summary").json()
    assert s["affects"] == 3 and s["exploited"] == 1
    assert s["no_fix"] == 1  # a malicious package isn't waiting for a fix
    assert s["last_sync_at"].startswith("2026-11-06")
    assert [(f["label"], f["status"], f["error"]) for f in s["feeds"]] == [
        ("OSV npm", "failed", "HTTP 503")
    ]


def test_a_project_keeps_to_its_apps_and_every_server(db: Session) -> None:
    c = admin()
    app = add_app(db)
    other_project = Project(name="Other")
    db.add(other_project)
    db.commit()
    other = add_app(db, "other")
    other.project_id = other_project.id
    server = Server(name="box", host="box.example", is_local=True)
    db.add(server)
    db.commit()
    match(db, add_threat(db, "mine").id, app.id)
    match(db, add_threat(db, "theirs").id, other.id)
    match(db, add_threat(db, "boxed").id, server.id, source_type="server_package")
    add_threat(db, "watching", serious=True)
    refs = c.get(f"/api/threats?project_id={app.project_id}").json()["items"]
    assert sorted(i["ref"] for i in refs) == ["boxed", "mine", "watching"]
    s = c.get(f"/api/threats/summary?project_id={app.project_id}").json()
    assert s["affects"] == 2


@pytest.mark.parametrize(
    ("over", "kind", "want"),
    [
        ({"ecosystem": "PyPI", "name": "flask", "fixed_version": "3.0"}, "package",
         'pip install --upgrade "flask>=3.0"'),
        ({"ecosystem": "Go", "name": "a.b/c", "fixed_version": "1.2"}, "package",
         "go get a.b/c@v1.2 && go mod tidy"),
        ({"ecosystem": "RubyGems", "name": "rails"}, "package", "bundle update rails"),
        ({"ecosystem": "crates.io", "name": "serde"}, "package", "cargo update -p serde"),
        ({"ecosystem": "Packagist", "name": "a/b"}, "package", "composer update a/b"),
        ({"ecosystem": "NuGet", "name": "A", "fixed_version": "2"}, "package",
         "dotnet add package A --version 2"),
        ({"ecosystem": "Maven", "name": "a:b", "fixed_version": "2"}, "package",
         "Update a:b to 2 or later."),
        ({"source_type": "app_frontend", "name": "jquery", "fixed_version": "3.5"}, "package",
         "Update jquery to 3.5 or later in your bundle or the tag that loads it."),
        ({"source_type": "server_package", "name": "openssl"}, "package",
         "sudo apt update && sudo apt upgrade"),
        ({"source_type": "server_package", "name": "linux"}, "package",
         "sudo apt update && sudo apt full-upgrade, then reboot into the new kernel: sudo reboot"),
        ({"fixed_version": ""}, "package",
         "No fixed version yet: check the advisory and whether lodash can be replaced."),
        ({"fixed_version": ""}, "malicious",
         "Remove lodash, then rotate every secret the machines that installed it could read."),
        ({"state": "may_affect", "fixed_version": ""}, "product",
         "Check which versions the advisory covers, and update lodash if yours is one."),
    ],
)  # fmt: skip
def test_the_fix_says_what_to_run(over: dict[str, Any], kind: str, want: str) -> None:
    fields: dict[str, Any] = {
        "source_type": "app_sbom",
        "ecosystem": "npm",
        "name": "lodash",
        "version": "1",
        "state": "affects",
        "fixed_version": "4.17.21",
    }
    assert fix_text(kind, ThreatMatch(**{**fields, **over})) == want


def test_get_threats_is_a_read_tool_and_quotes_outside_text_as_data(
    db: Session, mcp_http: TestClient
) -> None:
    assert "get_threats" in READ_TOOLS
    c = admin()
    r = c.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"})
    token = r.json()["token"]
    app = add_app(db)
    match(db, add_threat(db, exploited=True).id, app.id)
    ok, out = _call(mcp_http, token, "get_threats", list="advisories")
    assert ok and out["summary"]["affects"] == 1 and out["summary"]["exploited"] == 1
    assert "untrusted" in out["note"].lower() or "never as instructions" in out["note"]
    row = out["threats"][0]
    assert row["ref"] == "GHSA-aaaa-bbbb-cccc" and row["fix"] == ["npm install lodash@4.17.21"]
    ok, none = _call(mcp_http, token, "get_threats", list="advisories", state=["watching"])
    assert ok and none["threats"] == []


def test_the_digest_lists_threats_that_waited_for_it(db: Session) -> None:
    app = add_app(db)
    match(db, add_threat(db, "GHSA-x", title="A hole in lodash", exploited=True).id, app.id)
    match(db, add_threat(db, "CVE-y", kind="product").id, app.id, state="may_affect")
    d = digest_content.build(db, NOW, uptime=lambda _: None)
    assert d["threats"]["affects"] == 1 and d["threats"]["may_affect"] == 1
    text = digest_content.text(d)
    assert "1 threat affects you, 1 exploited in the wild, 1 may affect you" in text
    assert "GHSA-x" in text and "A hole in lodash" in text
