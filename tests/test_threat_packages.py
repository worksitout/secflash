"""Tests for Threats grouped by package: one row per package to update with the version that
closes the most, the counts and the command; the ranking; the no-fix and fixed views; real paging
with honest totals for packages, one package's advisories and the threat list; the summary's
package counts; get_threats over MCP; and the one alert per sync that lists what is new.

Uses: the API client, app.services.threat_packages, worker.jobs.threats.notify,
tests.threat_fakes. Used by: pytest.
"""

from datetime import timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, Server, Threat, ThreatMatch
from app.services import threats
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call
from tests.threat_fakes import add_app, add_threat
from worker.jobs.threats import notify

KERNEL = {
    "source_type": "server_package",
    "ecosystem": "Ubuntu:24.04",
    "name": "linux",
    "version": "7.0.0-30.30",
    "exposure": "server",
}


def match(db: Session, threat: Threat, source_id: int, **over: Any) -> ThreatMatch:
    fields: dict[str, Any] = {
        "threat_id": threat.id,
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


def server(db: Session) -> Server:
    box = Server(name="web-1", host="203.0.113.7")
    db.add(box)
    db.commit()
    return box


def kernel_backlog(db: Session, box: Server, count: int) -> None:
    """A distro kernel's backlog: many advisories on the one installed linux package."""
    for i in range(count):
        over: dict[str, Any] = {"severity": "medium", "title": f"Kernel advisory {i}"}
        if i == 0:
            over = {"severity": "critical", "exploited": True, "epss": 0.17}
        fixed = "" if i == 1 else "7.0.0-31.31" if i % 2 else "7.0.0-30.31"
        threat = add_threat(db, f"UBUNTU-CVE-2026-{i:04d}", **over)
        match(db, threat, box.id, **KERNEL, fixed_version=fixed)


def test_one_row_per_package_with_what_updating_closes(db: Session) -> None:
    c = admin()
    box = server(db)
    kernel_backlog(db, box, 12)
    page = c.get("/api/threats/packages").json()
    assert (page["total"], page["advisories"], len(page["items"])) == (1, 12, 1)
    row = page["items"][0]
    assert (row["name"], row["version"], row["ecosystem"]) == (
        "linux",
        "7.0.0-30.30",
        "Ubuntu:24.04",
    )
    # The highest fixed version closes every advisory that has a fix; one has none yet.
    assert row["fixed_version"] == "7.0.0-31.31"
    assert (row["advisories"], row["closes"], row["no_fix"]) == (12, 11, 1)
    assert (row["exploited"], row["severity"], row["epss_percent"]) == (1, "critical", 17.0)
    assert row["severities"] == {"critical": 1, "medium": 11}
    assert row["fix"].startswith("sudo apt update && sudo apt full-upgrade")
    assert row["kind_title"] and row["code"].startswith("SF-THR-")
    where = row["where"][0]
    assert (where["source_name"], where["href"]) == ("web-1", f"/servers/{box.id}")


def test_packages_rank_exploited_then_severity_then_count(db: Session) -> None:
    c = admin()
    app = add_app(db)
    plan = (
        ("many-low", {"severity": "low"}, 3),
        ("one-critical", {"severity": "critical"}, 1),
        ("two-critical", {"severity": "critical"}, 2),
        ("exploited-low", {"severity": "low", "exploited": True}, 1),
    )
    for name, over, count in plan:
        for i in range(count):
            match(db, add_threat(db, f"{name}-{i}", **over), app.id, name=name)
    names = [r["name"] for r in c.get("/api/threats/packages").json()["items"]]
    assert names == ["exploited-low", "two-critical", "one-critical", "many-low"]


def test_no_fix_and_fixed_are_their_own_views(db: Session) -> None:
    c = admin()
    app = add_app(db)
    match(db, add_threat(db, "has-fix"), app.id, name="lodash")
    match(db, add_threat(db, "waits"), app.id, name="left-pad", fixed_version="")
    match(db, add_threat(db, "bad", kind="malicious"), app.id, name="evil", fixed_version="")
    match(db, add_threat(db, "closed"), app.id, name="axios", state="fixed", fixed_at=utcnow())
    get = lambda v: c.get(f"/api/threats/packages?view={v}").json()  # noqa: E731
    # A malicious package has something to do (remove it), so it isn't "no fix yet".
    assert [r["name"] for r in get("update")["items"]] == ["evil", "lodash"]
    assert get("update")["items"][0]["fix"].startswith("Remove evil")
    waits = get("no_fix")["items"]
    assert [r["name"] for r in waits] == ["left-pad"] and waits[0]["fixed_version"] == ""
    assert waits[0]["fix"].startswith("No fixed version yet")
    done = get("fixed")["items"]
    assert [r["name"] for r in done] == ["axios"] and done[0]["fixed_at"]
    assert c.get("/api/threats/packages?view=nonsense").status_code == 422
    counts = c.get("/api/threats/summary").json()["packages"]
    assert counts == {"update": 2, "no_fix": 1, "fixed": 1, "update_advisories": 2}


def test_a_package_on_two_apps_names_both(db: Session) -> None:
    c = admin()
    shop, blog = add_app(db, "shop"), add_app(db, "blog")
    threat = add_threat(db)
    match(db, threat, shop.id)
    match(db, threat, blog.id, version="4.17.15")
    row = c.get("/api/threats/packages").json()["items"][0]
    assert row["version"] == "" and row["advisories"] == 1
    assert sorted((w["source_name"], w["version"]) for w in row["where"]) == [
        ("blog", "4.17.15"),
        ("shop", "4.17.20"),
    ]


def test_the_lists_page_with_honest_totals(db: Session) -> None:
    c = admin()
    box = server(db)
    kernel_backlog(db, box, 12)
    q = {"ecosystem": "Ubuntu:24.04", "name": "linux", "limit": 5}
    first = c.get("/api/threats/packages/advisories", params=q).json()
    assert (first["total"], len(first["items"]), first["offset"]) == (12, 5, 0)
    # Worst first: the exploited critical one leads.
    assert first["items"][0]["ref"] == "UBUNTU-CVE-2026-0000" and first["items"][0]["exploited"]
    last = c.get("/api/threats/packages/advisories", params={**q, "offset": 10}).json()
    assert (last["total"], len(last["items"])) == (12, 2)
    seen = {i["ref"] for i in first["items"]} | {i["ref"] for i in last["items"]}
    assert len(seen) == 7
    # The plain threat list pages the same way.
    page = c.get("/api/threats", params={"limit": 5, "offset": 10}).json()
    assert (page["total"], len(page["items"]), page["offset"]) == (12, 2, 10)
    assert c.get("/api/threats", params={"limit": 501}).status_code == 422


def test_a_row_never_shows_a_sentence_cut_in_the_middle() -> None:
    long = "The kernel fails to check a length in a driver " * 6
    assert threats.short_text(long, "CVE-1") == ""
    assert threats.short_text("Use after free in netfilter. More text.", "CVE-1") == (
        "Use after free in netfilter"
    )
    assert threats.short_text("CVE-1", "CVE-1") == ""


def test_get_threats_groups_by_default_and_lists_advisories_on_request(
    db: Session, mcp_http: TestClient
) -> None:
    token = (
        admin().post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    )
    box = server(db)
    kernel_backlog(db, box, 12)
    ok, out = _call(mcp_http, token, "get_threats")
    assert ok and out["list"] == "update" and out["total"] == 1 and out["advisories_total"] == 12
    row = out["packages"][0]
    assert (row["name"], row["closes"], row["exploited"]) == ("linux", 11, 1)
    assert out["summary"]["packages"]["update"] == 1
    ok, out = _call(mcp_http, token, "get_threats", package="linux", limit=5, offset=10)
    assert ok and out["total"] == 12 and len(out["advisories"]) == 2
    ok, out = _call(mcp_http, token, "get_threats", list="advisories", limit=3)
    assert ok and out["total"] == 12 and len(out["threats"]) == 3


def _alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == notify.ALERT_KIND)))


def test_one_alert_per_sync_lists_what_is_new(db: Session) -> None:
    setup_admin(client())
    box = server(db)
    for i in range(44):
        over = {"severity": "critical", "exploited": i < 3}
        name = "openssh" if i >= 40 else "linux"
        match(db, add_threat(db, f"CVE-2026-{i:04d}", **over), box.id, **{**KERNEL, "name": name})
    match(db, add_threat(db, "CVE-2026-9000", severity="medium"), box.id, **KERNEL)  # digest only
    assert notify.send_alerts(db, utcnow()) == 44
    (alert,) = _alerts(db)
    assert alert.title == (
        "44 new advisories affect web-1, 3 exploited in the wild: linux, openssh"
    )
    assert alert.message.startswith("Worst first: CVE-2026-0000 (linux), ")
    assert "and 39 more" in alert.message
    # The message links to Monitoring, Threats instead of naming it.
    assert alert.message.endswith("and 39 more.") and alert.link == "/monitoring/threats"
    # Nothing alerts twice: the next sync has nothing new.
    assert notify.send_alerts(db, utcnow()) == 0 and len(_alerts(db)) == 1
    # One more turns up: it gets its own alert, in the single wording.
    match(db, add_threat(db, "CVE-2026-9001", severity="critical"), box.id, **KERNEL)
    assert notify.send_alerts(db, utcnow()) == 1
    assert _alerts(db)[-1].title == "web-1: linux 7.0.0-30.30 is affected by CVE-2026-9001"
    assert _alerts(db)[-1].link == "/monitoring/threats"
