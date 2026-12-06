"""Tests for "Mark as expected" on results that aren't findings rows: server audit findings and
Cloud findings are JSON lists rebuilt on every run, so a small table keyed by scope, check_id and
location keeps a marked item hidden on the next run and out of its alert, and brings it back.

Uses: app.models, app.services (expected_items, server_audits), worker.jobs.cloud.run, the API
client. Used by: pytest.
"""

from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, CloudCheck, Event, ExpectedItem, Server, ServerAudit
from app.services.expected_items import mark
from app.services.server_audits import alert_new_issues
from app.services.settings import set_setting
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call, _token
from worker.jobs.cloud import PROVIDERS
from worker.jobs.cloud.run import _alert_new

SSH = {
    "check_id": "server.ssh_password",
    "category": "security",
    "location": "22",
    "severity": "medium",
    "title": "SSH takes passwords",
}
REDIS = {
    "check_id": "server.risky_port",
    "category": "security",
    "location": "6379",
    "severity": "critical",
    "title": "Redis open",
}
KEPT = {
    "check_id": "cloud.hetzner.no_firewall",
    "category": "security",
    "location": "web-1",
    "severity": "medium",
    "title": "No firewall",
}


def _server(db: Session, findings: list[dict[str, Any]]) -> tuple[TestClient, Server]:
    c = client()
    setup_admin(c)
    server = Server(name="web", host="web.example.com")
    db.add(server)
    db.commit()
    db.add(ServerAudit(server_id=server.id, status="done", findings=findings))
    db.commit()
    return c, server


def _set(c: TestClient, scope: str, item: dict[str, Any], expected: bool = True) -> Any:
    return c.post(
        "/api/expected",
        json={
            "scope": scope,
            "check_id": item["check_id"],
            "location": item["location"],
            "expected": expected,
        },
    )


def test_marked_server_finding_leaves_the_list_and_stays_hidden_next_audit(db: Session) -> None:
    c, server = _server(db, [SSH, REDIS])
    scope = f"server:{server.id}"
    r = _set(c, scope, SSH)
    assert r.status_code == 200, r.text

    audit = c.get(f"/api/servers/{server.id}/audits/latest").json()
    assert [f["check_id"] for f in audit["findings"]] == [REDIS["check_id"]]
    assert [f["check_id"] for f in audit["expected"]] == [SSH["check_id"]]

    # The findings list is rebuilt on each run; the marked item is still hidden.
    db.add(ServerAudit(server_id=server.id, status="done", findings=[SSH, REDIS]))
    db.commit()
    audit = c.get(f"/api/servers/{server.id}/audits/latest").json()
    assert [f["check_id"] for f in audit["findings"]] == [REDIS["check_id"]]

    # Marking it twice changes nothing; each item is one row.
    assert _set(c, scope, SSH).status_code == 200
    assert len(list(db.scalars(select(ExpectedItem)))) == 1

    assert _set(c, scope, SSH, expected=False).status_code == 200
    audit = c.get(f"/api/servers/{server.id}/audits/latest").json()
    assert {f["check_id"] for f in audit["findings"]} == {SSH["check_id"], REDIS["check_id"]}
    assert audit["expected"] == []


def test_each_change_is_logged_with_the_person(db: Session) -> None:
    c, server = _server(db, [SSH])
    _set(c, f"server:{server.id}", SSH)
    _set(c, f"server:{server.id}", SSH, expected=False)
    db.expire_all()
    marked = db.scalar(select(Event).where(Event.kind == "result_marked_expected"))
    back = db.scalar(select(Event).where(Event.kind == "result_brought_back"))
    assert marked is not None and marked.actor == "user" and marked.user_id is not None
    assert "SSH takes passwords" in marked.message and "web" in marked.message
    assert back is not None and back.user_id is not None


def test_audit_alert_skips_a_marked_item(db: Session) -> None:
    c, server = _server(db, [])
    mark(db, f"server:{server.id}", REDIS["check_id"], REDIS["location"])
    second = ServerAudit(server_id=server.id, status="done", findings=[REDIS])
    db.add(second)
    db.commit()
    alert_new_issues(db, server, second)
    assert db.scalar(select(Alert)) is None

    third = ServerAudit(server_id=server.id, status="done", findings=[REDIS, SSH])
    db.add(third)
    db.commit()
    alert_new_issues(db, server, third)
    alert = db.scalar(select(Alert))
    assert alert is not None and alert.message == "SSH takes passwords"


def test_scope_and_item_are_checked(db: Session) -> None:
    c, server = _server(db, [SSH])
    assert _set(c, "server:999999", SSH).status_code == 404
    assert _set(c, "cloud:nope", SSH).status_code == 404
    assert _set(c, "other:1", SSH).status_code == 422
    assert _set(c, f"server:{server.id}", REDIS).status_code == 422  # not in its newest audit


def test_members_can_mark_results(db: Session) -> None:
    c, server = _server(db, [SSH])
    member, _ = invite_user(c, "m@example.com")
    assert _set(member, f"server:{server.id}", SSH).status_code == 200


def test_removing_a_server_removes_its_marks(db: Session) -> None:
    c, server = _server(db, [SSH])
    other = Server(name="db", host="db.example.com")
    db.add(other)
    db.commit()
    mark(db, f"server:{other.id}", SSH["check_id"], SSH["location"])
    db.commit()
    _set(c, f"server:{server.id}", SSH)
    assert c.delete(f"/api/servers/{server.id}").status_code == 204
    db.expire_all()
    assert [i.scope for i in db.scalars(select(ExpectedItem))] == [f"server:{other.id}"]


def test_cloud_finding_hides_and_skips_its_alert(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "hetzner_token", "secret-token-value")
    db.add(CloudCheck(provider="hetzner", status="done", findings=[KEPT]))
    db.commit()
    assert _set(c, "cloud:hetzner", KEPT).status_code == 200

    row = next(r for r in c.get("/api/cloud").json() if r["provider"] == "hetzner")
    assert row["findings"] == []
    assert [f["check_id"] for f in row["expected"]] == [KEPT["check_id"]]

    # A check that found it as new doesn't alert; another new one does, alone.
    db.expire_all()
    other = {**KEPT, "check_id": "cloud.hetzner.other", "title": "Other"}
    _alert_new(db, "hetzner", PROVIDERS["hetzner"], [], [KEPT])
    assert db.scalar(select(Alert)) is None
    _alert_new(db, "hetzner", PROVIDERS["hetzner"], [], [KEPT, other])
    alert = db.scalar(select(Alert))
    assert alert is not None and alert.message == "Other"

    assert _set(c, "cloud:hetzner", KEPT, expected=False).status_code == 200
    row = next(r for r in c.get("/api/cloud").json() if r["provider"] == "hetzner")
    assert [f["check_id"] for f in row["findings"]] == [KEPT["check_id"]]


def test_mcp_shows_the_state_and_counts_only_the_rest(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    server = Server(name="web", host="web.example.com")
    db.add(server)
    db.commit()
    db.add(ServerAudit(server_id=server.id, status="done", findings=[SSH, REDIS]))
    db.add(CloudCheck(provider="hetzner", status="done", findings=[KEPT]))
    set_setting(db, "hetzner_token", "secret-token-value")
    db.commit()
    assert _set(c, f"server:{server.id}", SSH).status_code == 200
    assert _set(c, "cloud:hetzner", KEPT).status_code == 200

    ok, posture = _call(mcp_http, token, "get_servers", server_id=server.id)
    assert ok
    audit = posture["audit"]
    assert [f["check_id"] for f in audit["findings"]] == [REDIS["check_id"]]
    assert [f["check_id"] for f in audit["expected"]] == [SSH["check_id"]]
    assert audit["counts"] == {"critical": 1}

    ok, out = _call(mcp_http, token, "get_servers")
    assert ok
    cloud = next(r for r in out["cloud"]["untrusted_content"] if r["provider"] == "hetzner")
    assert cloud["findings"] == []
    assert [f["check_id"] for f in cloud["expected"]] == [KEPT["check_id"]]
