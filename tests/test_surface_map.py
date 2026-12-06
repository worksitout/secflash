"""Tests for the attack surface map and the data under it: what the DNS pass keeps per name, the
platform table, Cloudflare's proxied names, how a name gets its front and its place from the
hosting checks and servers, and the map's boxes and lines (never ran, three names, 200 names,
a dangling name, a server with containers, cloud mode, the API and the MCP part). Faked DNS and
stored rows only: no network.
Uses: app.services (surface_map, surface_names), worker.jobs (dangling_dns, surface_names,
cloud.cloudflare), core.host_platform, tests.helpers, tests.threat_fakes. Used by: pytest.
"""

from hashlib import sha256
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, CloudCheck, Finding, Server, ServerAudit
from app.services import surface_map
from app.services import surface_names as sn
from core import cloud_mode
from core.host_platform import platform_of
from tests.helpers import client, invite_user, setup_admin
from tests.mcp_helpers import _call
from tests.threat_fakes import add_app
from worker.jobs import dangling_dns as dd
from worker.jobs import surface_names as stored_names
from worker.jobs.cloud.cloudflare import proxied_names

ZONE: dict[str, dd.Step] = {
    "www.shop.example": ("cname", "cname.vercel-dns.com"),
    "old.shop.example": ("cname", "gone.host.example"),
    "gone.host.example": ("nxdomain", ""),
    "dead.shop.example": ("nxdomain", ""),
}
ADDRESSES = {"api.shop.example": ["203.0.113.10"], "cname.vercel-dns.com": ["76.76.21.21"]}


def name_row(host: str, **over: Any) -> dict[str, Any]:
    row = {
        "host": host,
        "dns": "resolves",
        "cname": "",
        "addresses": ["203.0.113.10"],
        "platform": "",
        "platform_firewall": "",
        "live": True,
        "url": f"https://{host}",
    }
    return {**row, **over}


def save_surface(db: Session, app: App, names: list[dict[str, Any]], **over: Any) -> None:
    data = {
        "domain": "shop.example",
        "subdomains": [n["host"] for n in names],
        "probed": True,
        "names": names,
        "looks": [],
        "ports_seen_by": "shodan",
        "known_holes_checked": True,
        "dns": {"checked": len(names), "unchecked": 0, "dangling": 0},
    }
    db.add(CheckResult(app_id=app.id, scan_id=None, source="attack_surface", data={**data, **over}))
    db.commit()


def issue(db: Session, app: App, check_id: str, location: str, **over: Any) -> Finding:
    fields: dict[str, Any] = {
        "app_id": app.id,
        "fingerprint": sha256(f"{check_id}{location}".encode()).hexdigest(),
        "source": "attack_surface",
        "check_id": check_id,
        "category": "security",
        "severity": "medium",
        "title": check_id,
        "location": location,
        "status": "open",
    }
    row = Finding(**{**fields, **over})
    db.add(row)
    db.commit()
    return row


def cloud(db: Session, provider: str, data: dict[str, Any]) -> None:
    db.add(CloudCheck(provider=provider, status="done", data=data, checked_at=utcnow()))
    db.commit()


def by_id(built: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {n["id"]: n for n in built["nodes"]}


def lines(built: dict[str, Any]) -> set[tuple[str, str]]:
    return {(e["source"], e["target"]) for e in built["edges"]}


# --- what the check stores ----------------------------------------------------------------------


def test_the_dns_pass_keeps_the_chain_end_and_addresses() -> None:
    hosts = ["api.shop.example", "www.shop.example", "old.shop.example", "dead.shop.example"]
    out = dd.check_hosts(
        hosts,
        lookup=lambda name: ZONE.get(name, ("end", "")),
        resolve=lambda name: ADDRESSES.get(name, []),
    )
    assert out.hosts["api.shop.example"].addresses == ["203.0.113.10"]
    assert out.hosts["www.shop.example"].chain[-1] == "cname.vercel-dns.com"
    assert out.hosts["www.shop.example"].addresses == ["76.76.21.21"]
    assert out.hosts["old.shop.example"].state == "dangling"
    assert out.hosts["dead.shop.example"].exists is False
    # The findings are what they were before addresses were kept.
    assert [f.location for f in out.findings] == ["old.shop.example"]

    live = [{"host": "api.shop.example", "url": "https://api.shop.example", "webserver": "nginx"}]
    rows = {
        r["host"]: r for r in stored_names.build([*hosts, "late.shop.example"], out, live, True)
    }
    assert rows["api.shop.example"] | {"host": ""} == {
        "host": "",
        "dns": "resolves",
        "cname": "",
        "addresses": ["203.0.113.10"],
        "platform": "",
        "platform_firewall": "",
        "live": True,
        "url": "https://api.shop.example",
    }
    assert rows["www.shop.example"]["platform"] == "Vercel"
    assert rows["www.shop.example"]["platform_firewall"] == "Vercel Firewall"
    assert rows["www.shop.example"]["live"] is False
    assert rows["old.shop.example"]["dns"] == "dangling"
    assert rows["old.shop.example"]["cname"] == "gone.host.example"
    assert rows["dead.shop.example"]["dns"] == "gone"
    assert rows["late.shop.example"]["dns"] == "unchecked"
    # No probe: a name is never called down.
    assert stored_names.build(hosts, out, [], False)[0]["live"] is None


def test_platforms_come_from_the_cname_or_the_server_header() -> None:
    assert platform_of("cname.vercel-dns.com.").name == "Vercel"  # type: ignore[union-attr]
    assert platform_of("shop.netlify.app").firewall == ""  # type: ignore[union-attr]
    assert platform_of("", "cloudflare").firewall == "Cloudflare"  # type: ignore[union-attr]
    assert platform_of("notvercel-dns.com") is None
    assert platform_of("", "nginx") is None


def test_cloudflare_names_say_whether_they_are_proxied() -> None:
    records = [
        {"type": "A", "name": "shop.example", "proxied": True},
        {"type": "AAAA", "name": "shop.example", "proxied": True},
        {"type": "A", "name": "API.shop.example", "proxied": True},
        {"type": "AAAA", "name": "api.shop.example", "proxied": False},
        {"type": "CNAME", "name": "www.shop.example", "proxied": False},
        {"type": "TXT", "name": "txt.shop.example", "proxied": False},
    ]
    assert proxied_names(records) == {
        "shop.example": True,
        "api.shop.example": False,
        "www.shop.example": False,
    }


# --- front and place ----------------------------------------------------------------------------


def test_a_name_gets_its_front_and_place_from_the_hosting_checks(db: Session) -> None:
    cloud(
        db,
        "cloudflare",
        {"zones": [{"names": {"cf.shop.example": True, "raw.shop.example": False}}]},
    )
    machines = [
        {"name": "web-1", "ip": "203.0.113.10", "firewalled": True, "allowed_ports": [22, 443]},
        {"name": "db-1", "ip": "203.0.113.11", "firewalled": False},
        {"name": "wide", "ip": "203.0.113.12", "firewalled": True, "allows_wide_range": True},
    ]
    cloud(db, "hetzner", {"servers": machines})
    rows = [
        name_row("cf.shop.example", addresses=["104.16.0.1"]),
        name_row("api.shop.example"),
        name_row("db.shop.example", addresses=["203.0.113.11"]),
        name_row("wide.shop.example", addresses=["203.0.113.12"]),
        name_row("raw.shop.example", addresses=["198.51.100.7"]),
        name_row("www.shop.example", platform="Vercel", platform_firewall="Vercel Firewall"),
        name_row("docs.shop.example", platform="Netlify", addresses=["198.51.100.8"]),
        name_row("x.shop.example", addresses=["198.51.100.9"]),
        name_row("old.shop.example", dns="dangling", cname="gone.host.example", addresses=[]),
        name_row("dead.shop.example", dns="gone", addresses=[], live=False),
    ]
    got = {n.host.split(".")[0]: n for n in sn.read(rows, sn.sources(db))}
    assert (got["cf"].front.kind, got["cf"].target.kind) == (sn.PROXY, sn.HIDDEN)
    assert got["api"].front == sn.Front(sn.FIREWALL, "Hetzner firewall", "Lets in 22, 443")
    assert (got["api"].target.kind, got["api"].target.label) == (sn.MACHINE, "web-1")
    assert got["db"].front == sn.Front(sn.NO_FIREWALL, "No firewall", "Hetzner: none set")
    assert got["wide"].front.detail == "Lets a wide range in"
    assert got["raw"].front.kind == sn.AROUND_PROXY
    assert got["raw"].target.kind == sn.ADDRESS
    # The machine at the address wins over the platform's name: www has the Hetzner address here.
    assert got["www"].front.kind == sn.FIREWALL
    assert (got["docs"].front.kind, got["docs"].target.label) == (sn.UNKNOWN, "Netlify")
    assert (got["x"].front.kind, got["x"].target.kind) == (sn.UNKNOWN, sn.ADDRESS)
    assert (got["old"].target.kind, got["old"].target.label) == (sn.MISSING, "gone.host.example")
    assert got["dead"].target.kind == sn.NOWHERE


def test_a_result_saved_before_names_were_kept_has_none() -> None:
    assert sn.stored({"subdomains": ["a.example"]}) is None
    assert sn.stored({"names": []}) == []


# --- the map ------------------------------------------------------------------------------------


def test_an_app_the_check_never_ran_on_is_not_checked(db: Session) -> None:
    built = surface_map.build(db, add_app(db))
    assert built["checked"] is False
    assert built["nodes"] == [] and built["edges"] == []
    assert {p["state"] for p in built["parts"]} == {"not_checked"}
    assert all(p["as_of"] is None for p in built["parts"])


def test_three_names_draw_domain_names_fronts_places_and_ports(db: Session) -> None:
    app = add_app(db)
    rows = [
        name_row("shop.example", platform="Vercel", platform_firewall="Vercel Firewall"),
        name_row("api.shop.example", addresses=["203.0.113.20"]),
        name_row("staging.shop.example", addresses=["203.0.113.20"]),
    ]
    looks = [
        {"ip": "203.0.113.20", "host": "api.shop.example", "ports": [22, 443, 5432], "cves": 0}
    ]
    save_surface(db, app, rows, looks=looks)
    risky = issue(
        db,
        app,
        "surface.ports.203.0.113.20",
        "api.shop.example",
        evidence={
            "ip": "203.0.113.20",
            "ports": [22, 443, 5432],
            "sensitive": {"5432": "Postgres"},
        },
    )
    issue(db, app, "surface.nonprod", "staging.shop.example", title="Non-production host is public")
    issue(db, app, "headers.csp", "https://shop.example/", severity="info", category="security")
    issue(db, app, "speed.lcp", "https://shop.example/", category="speed")
    issue(db, app, "surface.takeover", "api.shop.example", status="fixed", fingerprint="f")

    built = surface_map.build(db, app)
    nodes = by_id(built)
    assert built["checked"] is True and built["domain"] == "shop.example"
    assert nodes["domain"]["subtitle"] == "3 names"
    # Problems come first in the names column; the app's own name follows.
    order = [n["title"] for n in built["nodes"] if n["column"] == "names"]
    assert order == ["api", "staging", "shop.example"]
    assert nodes["name:staging.shop.example"]["tone"] == "warning"
    assert nodes["name:staging.shop.example"]["subtitle"] == "Non-production host is public"
    assert nodes["name:api.shop.example"]["finding_id"] == risky.id
    # A speed issue isn't a surface problem; the info one shows as a note on the app's own name.
    assert nodes["name:shop.example"]["tone"] == "info"

    place = "place:address:203.0.113.20"
    slot = f"front:unknown::{'address:203.0.113.20'}"
    assert nodes[slot]["slot"] is True and nodes[slot]["title"] == "Not checked"
    assert {
        ("name:api.shop.example", slot),
        ("name:staging.shop.example", slot),
        (slot, place),
    } <= lines(built)
    assert nodes["front:platform:Vercel Firewall:hosting:Vercel"]["slot"] is False
    assert nodes["place:hosting:Vercel"]["title"] == "Vercel"

    ports = {n["title"]: n for n in built["nodes"] if n["kind"] == "port"}
    assert set(ports) == {"22 SSH", "443 HTTPS", "5432 Postgres"}
    assert ports["5432 Postgres"]["tone"] == "warning"
    assert ports["5432 Postgres"]["finding_id"] == risky.id
    assert ports["22 SSH"]["subtitle"] == "Seen by Shodan"
    # The shared platform only shows what answered for this app's name.
    assert nodes["place:hosting:Vercel:443"]["subtitle"] == "Answered the probe"
    edge = next(e for e in built["edges"] if e["target"] == f"{place}:5432")
    assert edge["tone"] == "warning"
    assert built["counts"] == {"names": 3, "places": 2, "ports": 4, "problems": 3}
    parts = {p["id"]: p for p in built["parts"]}
    assert parts["dns"]["state"] == "read" and parts["dns"]["as_of"] is not None
    assert parts["front"]["state"] == "not_checked"
    assert parts["servers"]["state"] == "not_checked"


def test_a_place_nothing_looked_at_says_not_checked(db: Session) -> None:
    app = add_app(db)
    save_surface(db, app, [name_row("shop.example", live=None, url=None)], probed=False)
    nodes = by_id(surface_map.build(db, app))
    unread = nodes["place:address:203.0.113.10:ports"]
    assert (unread["kind"], unread["title"], unread["slot"]) == ("unread", "Not checked", True)
    assert nodes["name:shop.example"]["tone"] == "muted"


def test_names_that_do_not_answer_fold_and_200_names_stay_small(db: Session) -> None:
    app = add_app(db)
    rows = [name_row("shop.example")]
    rows += [name_row(f"a{i:03}.shop.example") for i in range(120)]
    rows += [name_row(f"b{i:03}.shop.example", addresses=["203.0.113.30"]) for i in range(40)]
    rows += [name_row(f"z{i:03}.shop.example", live=False, addresses=[]) for i in range(39)]
    rows += [
        name_row(
            "old.shop.example", dns="dangling", cname="gone.host.example", addresses=[], live=False
        )
    ]
    save_surface(db, app, rows)
    dangling = issue(db, app, "surface.dangling_cname", "old.shop.example")
    built = surface_map.build(db, app)
    nodes = by_id(built)
    names = [n for n in built["nodes"] if n["column"] == "names"]
    # The problem, the app, four of each place, a fold per place and the fold of the silent ones.
    assert len(names) == 1 + 1 + 4 + 4 + 2 + 1
    assert names[0]["title"] == "old" and names[0]["finding_id"] == dangling.id
    quiet = nodes["fold:quiet"]
    assert (quiet["title"], quiet["subtitle"], quiet["tone"]) == (
        "+ 39 names",
        "Unused",
        "muted",
    )
    assert (
        len(quiet["details"]) == 31 and quiet["details"][-1]["title"] == "and 9 more in the table"
    )
    fold = nodes["fold:address:203.0.113.10"]
    assert fold["title"] == "+ 116 names" and fold["details"][0]["title"] == "a004"
    assert ("fold:address:203.0.113.10", "front:unknown::address:203.0.113.10") in lines(built)
    # The dangling name goes straight to the missing target, with nothing in front.
    missing = nodes["place:missing:gone.host.example"]
    assert (missing["tone"], missing["finding_id"]) == ("warning", dangling.id)
    edge = next(e for e in built["edges"] if e["target"] == "place:missing:gone.host.example")
    assert (edge["source"], edge["style"], edge["tone"]) == (
        "name:old.shop.example",
        "dashed",
        "warning",
    )
    assert built["counts"]["names"] == 201
    assert len(built["nodes"]) < 40


def test_a_server_opens_to_its_containers_and_what_they_listen_on(db: Session) -> None:
    app = add_app(db)
    box = Server(name="Web box", host="203.0.113.10")
    db.add(box)
    db.flush()
    data = {
        "address": "203.0.113.10",
        "open_ports": [22, 443, 5432],
        "firewall": "Hetzner",
        "containers": [{"name": "web"}, {"name": "db"}, {"name": "worker"}],
        "ports": [
            {"port": 22, "container": "", "exposure": "public"},
            {"port": 443, "container": "web", "exposure": "public"},
            {"port": 5432, "container": "db", "exposure": "public"},
            {"port": 6379, "container": "db", "exposure": "local"},
        ],
    }
    exposed = {
        "check_id": "server.port_exposed.5432",
        "severity": "medium",
        "title": "x",
        "location": "h",
    }
    db.add(
        ServerAudit(
            server_id=box.id, status="done", data=data, findings=[exposed], finished_at=utcnow()
        )
    )
    db.commit()
    save_surface(db, app, [name_row("shop.example")])
    built = surface_map.build(db, app)
    nodes = by_id(built)
    place = nodes[f"place:server:{box.id}"]
    assert (place["title"], place["subtitle"], place["tone"]) == (
        "Web box",
        "203.0.113.10",
        "warning",
    )
    assert place["link"] == f"/servers/{box.id}"
    rows = {d["title"]: d for d in place["details"]}
    assert list(rows) == ["web", "db", "worker", "On the host"]
    assert rows["db"]["note"] == "5432 open, 6379 this box only"
    assert rows["db"]["tone"] == "warning"
    assert rows["worker"]["note"] == "Publishes nothing"
    assert rows["On the host"]["note"] == "22 open"
    # The audit matched this box to its host's firewall by name.
    assert nodes[f"front:firewall:Hetzner firewall:server:{box.id}"]["slot"] is False
    assert {n["title"] for n in built["nodes"] if n["kind"] == "port"} == {
        "22 SSH",
        "443 HTTPS",
        "5432 Postgres",
    }
    assert {p["id"]: p["state"] for p in built["parts"]}["servers"] == "read"


def test_cloud_mode_leaves_out_the_local_box(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    app = add_app(db)
    box = Server(name="This server", host="203.0.113.10", is_local=True)
    db.add(box)
    db.flush()
    db.add(ServerAudit(server_id=box.id, status="done", data={"address": "203.0.113.10"}))
    db.commit()
    save_surface(
        db, app, [name_row("shop.example")], ports_seen_by="secflash", known_holes_checked=False
    )
    assert f"place:server:{box.id}" in by_id(surface_map.build(db, app))
    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    built = surface_map.build(db, app)
    assert f"place:server:{box.id}" not in by_id(built)
    assert "place:address:203.0.113.10" in by_id(built)
    parts = {p["id"]: p for p in built["parts"]}
    assert parts["servers"]["note"] == "Seen from outside only."
    assert parts["ports"]["note"] == "This app's own address only."


def test_an_older_result_without_names_still_draws_what_it_has(db: Session) -> None:
    app = add_app(db)
    data = {
        "domain": "shop.example",
        "subdomains": ["shop.example", "a.shop.example"],
        "probed": False,
    }
    db.add(CheckResult(app_id=app.id, scan_id=None, source="attack_surface", data=data))
    db.commit()
    built = surface_map.build(db, app)
    assert [n["id"] for n in built["nodes"]] == ["domain", "name:shop.example", "fold:quiet"]
    assert {p["id"]: p["state"] for p in built["parts"]}["dns"] == "not_checked"


# --- the API and MCP ----------------------------------------------------------------------------


def test_members_read_the_map_and_strangers_do_not(db: Session, mcp_http: TestClient) -> None:
    app = add_app(db)
    save_surface(db, app, [name_row("shop.example")])
    admin: TestClient = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    r = member.get(f"/api/apps/{app.id}/inventory/surface-map")
    assert r.status_code == 200
    body = r.json()
    assert body["checked"] is True and body["nodes"][0]["id"] == "domain"
    assert client().get(f"/api/apps/{app.id}/inventory/surface-map").status_code == 401
    assert admin.get("/api/apps/999999/inventory/surface-map").status_code == 404
    # The Domains table reads the same names.
    row = admin.get(f"/api/apps/{app.id}/inventory").json()["domains"][0]
    assert row["points_at"] == "203.0.113.10"

    token = admin.post("/api/mcp-tokens", json={"name": "Claude", "scope": "read"}).json()["token"]
    ok, out = _call(mcp_http, token, "get_inventory", app_id=app.id, part="surface_map")
    assert ok and out["surface_map"]["nodes"] == body["nodes"]
    assert out["surface_map"]["parts"][0]["as_of"] == body["parts"][0]["as_of"]
