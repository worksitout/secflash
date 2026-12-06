"""Tests for the hosting integrations: what each one reads and flags through a fake API (Hetzner
Cloud, Cloudflare, Supabase, Vercel, DigitalOcean), that a bad token keeps the last results, the
daily queue, the routes, alerts on new issues, and that keys never reach results.

Uses: worker.jobs.cloud, app.routes.cloud, respx, tests.helpers. Used by: pytest.
"""

from datetime import timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, CloudCheck, Job
from app.services.settings import set_setting
from core.findings import Severity
from tests.helpers import client, invite_user, setup_admin
from worker.jobs.cloud import PROVIDERS, cloudflare, digitalocean, hetzner, supabase, vercel
from worker.jobs.cloud.base import CloudError
from worker.jobs.cloud.run import queue_due_cloud_checks
from worker.main import run_one
from worker.queue import enqueue

HC = "https://api.hetzner.cloud/v1"
CF = "https://api.cloudflare.com/client/v4"
SB = "https://api.supabase.com/v1"
VC = "https://api.vercel.com"
DO = "https://api.digitalocean.com/v2"
TOKEN = "secret-token-value"


def _ids(findings: list[Any]) -> dict[str, Any]:
    return {f.check_id: f for f in findings}


def _hetzner_api(
    servers: list[dict[str, Any]],
    firewalls: list[dict[str, Any]],
    volumes: list[dict[str, Any]] | None = None,
    snapshots: list[dict[str, Any]] | None = None,
    **more: list[dict[str, Any]],
) -> None:
    """`more` fills the lists the exposure checks read: load_balancers, networks, primary_ips."""
    lists = {
        "servers": servers,
        "firewalls": firewalls,
        "volumes": volumes or [],
        "images": snapshots or [],
        **{key: more.get(key, []) for key in ("load_balancers", "networks", "primary_ips")},
    }
    for key, items in lists.items():
        respx.get(f"{HC}/{key}").mock(
            return_value=httpx.Response(
                200, json={key: items, "meta": {"pagination": {"next_page": None}}}
            )
        )


def _server(name: str, firewalls: list[int], backups: bool = True, id_: int = 1) -> dict[str, Any]:
    return {
        "id": id_,
        "name": name,
        "backup_window": "22-02" if backups else None,
        "public_net": {
            "ipv4": {"ip": "2.3.4.5"},
            "firewalls": [{"id": f, "status": "applied"} for f in firewalls],
        },
    }


def _rule(port: str, sources: list[str]) -> dict[str, Any]:
    return {"direction": "in", "protocol": "tcp", "port": port, "source_ips": sources}


WORLD = ["0.0.0.0/0", "::/0"]


@respx.mock
def test_hetzner_flags_a_server_with_no_firewall() -> None:
    _hetzner_api([_server("box", [])], [])
    findings, data = hetzner.check(TOKEN)
    f = _ids(findings)["cloud.hetzner.no_firewall.box"]
    assert f.severity == Severity.medium
    assert data["servers"][0]["firewalled"] is False


@respx.mock
def test_hetzner_flags_a_risky_port_open_to_the_world() -> None:
    fw = {"id": 9, "name": "web", "rules": [_rule("5432", WORLD), _rule("443", WORLD)]}
    _hetzner_api([_server("box", [9])], [fw])
    found = _ids(hetzner.check(TOKEN)[0])
    assert found["cloud.hetzner.open_port.web.5432"].severity == Severity.medium
    assert "cloud.hetzner.open_port.web.443" not in found


@respx.mock
def test_hetzner_is_happy_with_a_port_limited_to_one_address() -> None:
    fw = {"id": 9, "name": "web", "rules": [_rule("5432", ["10.0.0.1/32"])]}
    _hetzner_api([_server("box", [9])], [fw])
    assert hetzner.check(TOKEN)[0] == []


@respx.mock
def test_hetzner_records_what_the_firewall_allows_from_anywhere() -> None:
    fw = {
        "id": 9,
        "name": "web",
        "rules": [_rule("80-81", WORLD), _rule("22", ["10.0.0.1/32"])],
    }
    _hetzner_api([_server("box", [9])], [fw])
    assert hetzner.check(TOKEN)[1]["servers"][0]["allowed_ports"] == [80, 81]


@respx.mock
def test_hetzner_flags_a_firewall_applied_to_nothing() -> None:
    fw = {"id": 9, "name": "old", "rules": []}
    _hetzner_api([_server("box", [])], [fw])
    assert _ids(hetzner.check(TOKEN)[0])["cloud.hetzner.unused_firewall.old"].severity == (
        Severity.info
    )


@respx.mock
def test_a_rejected_token_says_so_in_words() -> None:
    respx.get(f"{HC}/servers").mock(return_value=httpx.Response(401, json={}))
    with pytest.raises(CloudError, match="token"):
        hetzner.check(TOKEN)


CF_RULE = {"action": "execute", "enabled": True}


def _cf_part(path: str, result: Any, status: int = 200) -> None:
    """One of the zone's protection reads: its answer, or a refusal or 404 with `status`."""
    respx.get(f"{CF}/zones/z1/{path}").mock(
        return_value=httpx.Response(status, json={"result": result})
    )


def _cf_api(
    settings: dict[str, Any], records: list[dict[str, Any]], plan: str = "free", kind: str = "full"
) -> None:
    """A zone with every protection on; a test overrides the part it's about with _cf_part."""
    zone = {"id": "z1", "name": "example.com", "type": kind, "plan": {"legacy_id": plan}}
    respx.get(f"{CF}/zones").mock(
        return_value=httpx.Response(200, json={"result": [zone], "result_info": {"total_pages": 1}})
    )
    # No account: a test about the account's own parts mocks this itself, after this call.
    respx.get(f"{CF}/accounts").mock(return_value=httpx.Response(200, json={"result": []}))
    _cf_part("rulesets/phases/http_request_firewall_managed/entrypoint", {"rules": [CF_RULE]})
    _cf_part("rulesets/phases/http_ratelimit/entrypoint", {"rules": [CF_RULE]})
    _cf_part("bot_management", {"fight_mode": True})
    _cf_part("dnssec", {"status": "active"})
    respx.get(f"{CF}/zones/z1/settings").mock(
        return_value=httpx.Response(
            200, json={"result": [{"id": k, "value": v} for k, v in settings.items()]}
        )
    )
    respx.get(f"{CF}/zones/z1/dns_records").mock(
        return_value=httpx.Response(
            200, json={"result": records, "result_info": {"total_pages": 1}}
        )
    )


GOOD = {"ssl": "strict", "always_use_https": "on", "min_tls_version": "1.2"}


def _record(name: str, content: str, proxied: bool) -> dict[str, Any]:
    return {"type": "A", "name": name, "content": content, "proxied": proxied}


@respx.mock
def test_cloudflare_is_quiet_on_a_good_zone() -> None:
    _cf_api(GOOD, [_record("example.com", "1.1.1.1", True)])
    findings, data = cloudflare.check(TOKEN)
    assert findings == []
    assert data["zones"][0]["name"] == "example.com"


@respx.mock
def test_cloudflare_flags_weak_ssl_settings() -> None:
    _cf_api(
        {"ssl": "flexible", "always_use_https": "off", "min_tls_version": "1.0"},
        [_record("example.com", "1.1.1.1", True)],
    )
    found = _ids(cloudflare.check(TOKEN)[0])
    assert found["cloud.cloudflare.ssl_mode.example.com"].severity == Severity.medium
    assert found["cloud.cloudflare.always_https.example.com"].severity == Severity.info
    assert found["cloud.cloudflare.min_tls.example.com"].severity == Severity.medium


@respx.mock
def test_cloudflare_ssl_off_is_critical() -> None:
    _cf_api({**GOOD, "ssl": "off"}, [_record("example.com", "1.1.1.1", True)])
    found = _ids(cloudflare.check(TOKEN)[0])
    assert found["cloud.cloudflare.ssl_mode.example.com"].severity == Severity.critical


@respx.mock
def test_cloudflare_ssl_settings_say_nothing_about_a_zone_that_proxies_nothing() -> None:
    """Cloudflare only answers DNS for it: its SSL mode and TLS floor touch no traffic."""
    _cf_api(
        {"ssl": "off", "always_use_https": "off", "min_tls_version": "1.0"},
        [_record("example.com", "1.1.1.1", False)],
    )
    found = _ids(cloudflare.check(TOKEN)[0])
    assert not [i for i in found if ".ssl_mode." in i or ".always_https." in i or ".min_tls." in i]


@respx.mock
def test_an_unproxied_record_on_a_proxied_address_exposes_the_origin() -> None:
    _cf_api(
        GOOD,
        [
            _record("example.com", "1.1.1.1", True),
            _record("direct.example.com", "1.1.1.1", False),
            _record("mail.example.com", "9.9.9.9", False),
        ],
    )
    found = _ids(cloudflare.check(TOKEN)[0])
    f = found["cloud.cloudflare.origin_exposed.direct.example.com"]
    assert f.severity == Severity.medium
    assert "cloud.cloudflare.origin_exposed.mail.example.com" not in found


@respx.mock
def test_supabase_turns_advisors_into_findings_with_no_table_data() -> None:
    _sb_settings()
    respx.get(f"{SB}/projects").mock(
        return_value=httpx.Response(200, json=[{"id": "abc", "name": "shop"}])
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(200, json={"pitr_enabled": True, "backups": []})
    )
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(
            200,
            json={
                "lints": [
                    {
                        "name": "rls_disabled_in_public",
                        "title": "RLS Disabled in Public",
                        "level": "ERROR",
                        "detail": "Table public.users is public",
                        "remediation": "https://supabase.com/docs/x",
                        "cache_key": "rls_disabled_in_public_public_users",
                    },
                    {
                        "name": "function_search_path",
                        "title": "Search path",
                        "level": "WARN",
                        "detail": "x",
                        "cache_key": "fsp_a",
                    },
                ]
            },
        )
    )
    findings, data = supabase.check(TOKEN)
    found = _ids(findings)
    rls = found["cloud.supabase.rls_disabled_in_public.rls_disabled_in_public_public_users"]
    assert rls.severity == Severity.critical
    assert found["cloud.supabase.function_search_path.fsp_a"].severity == Severity.medium
    assert data["projects"] == [{"name": "shop", "issues": 2, "pitr": True}]


def _vc_api(projects: list[dict[str, Any]], **answers: Any) -> None:
    """Vercel with these projects and nothing wrong above them; a test overrides a part by its
    name: tokens, domains, firewall, team (for team id "team1")."""
    lists = {"v9/projects": ("projects", projects)}
    lists["v5/user/tokens"] = ("tokens", answers.get("tokens", []))
    lists["v5/domains"] = ("domains", answers.get("domains", []))
    for path, (key, items) in lists.items():
        respx.get(f"{VC}/{path}").mock(
            return_value=httpx.Response(200, json={key: items, "pagination": {"next": None}})
        )
    respx.get(f"{VC}/v1/security/firewall/config/active").mock(
        return_value=httpx.Response(200, json=answers.get("firewall", {"firewallEnabled": True}))
    )
    respx.get(f"{VC}/v2/teams/team1").mock(
        return_value=httpx.Response(200, json=answers.get("team", {"id": "team1"}))
    )


@respx.mock
def test_vercel_reads_projects_and_never_touches_env_values() -> None:
    project = {
        "id": "p1",
        "name": "site",
        "ssoProtection": None,
        "passwordProtection": None,
        "gitForkProtection": False,
        "directoryListing": True,
    }
    _vc_api([project])
    findings, data = vercel.check(TOKEN)
    found = _ids(findings)
    assert found["cloud.vercel.previews_public.site"].severity == Severity.info
    assert found["cloud.vercel.fork_protection.site"].severity == Severity.medium
    assert found["cloud.vercel.directory_listing.site"].severity == Severity.medium
    assert data["projects"] == [{"name": "site", "previews_protected": False}]
    assert {call.request.method for call in respx.calls} == {"GET"}
    assert not any("env" in call.request.url.path for call in respx.calls)


def _do_backups(
    policies: dict[str, Any] | None = None, snapshots: list[dict[str, Any]] | None = None
) -> None:
    respx.get(f"{DO}/droplets/backups/policies").mock(
        return_value=httpx.Response(200, json={"policies": policies or {}, "links": {}})
    )
    respx.get(f"{DO}/snapshots").mock(
        return_value=httpx.Response(200, json={"snapshots": snapshots or [], "links": {}})
    )


def _do_api(droplets: list[dict[str, Any]], firewalls: list[dict[str, Any]]) -> None:
    """Droplets and firewalls, with backups on for every Droplet."""
    respx.get(f"{DO}/droplets").mock(
        return_value=httpx.Response(200, json={"droplets": droplets, "links": {}})
    )
    respx.get(f"{DO}/firewalls").mock(
        return_value=httpx.Response(200, json={"firewalls": firewalls, "links": {}})
    )
    _do_backups({str(d["id"]): {"backup_enabled": True} for d in droplets})
    _do_exposure()


DO_EXPOSURE = {
    "databases": "databases",
    "load_balancers": "load_balancers",
    "kubernetes/clusters": "kubernetes_clusters",
    "cdn/endpoints": "endpoints",
    "reserved_ips": "reserved_ips",
    "volumes": "volumes",
    "apps": "apps",  # App Platform, for Find your apps
}


def _do_exposure(**lists: list[dict[str, Any]]) -> None:
    """The lists the exposure checks read, by the key of each answer; empty unless given."""
    for path, key in DO_EXPOSURE.items():
        respx.get(f"{DO}/{path}").mock(
            return_value=httpx.Response(200, json={key: lists.get(key, []), "links": {}})
        )


SB_AUTH = {
    "mailer_autoconfirm": False,
    "external_email_enabled": True,
    "disable_signup": False,
    "password_min_length": 12,
    "password_hibp_enabled": True,
    "security_captcha_enabled": True,
}


def _sb_settings(ref: str = "abc", **answers: Any) -> None:
    """A Supabase project's settings as a careful owner leaves them; a test overrides a part by
    its name: buckets, network, ssl, auth."""
    parts = {
        "storage/buckets": answers.get("buckets", []),
        "network-restrictions": answers.get(
            "network", {"config": {"dbAllowedCidrs": ["1.2.3.4/32"]}}
        ),
        "ssl-enforcement": answers.get("ssl", {"currentConfig": {"database": True}}),
        "config/auth": answers.get("auth", SB_AUTH),
    }
    for path, answer in parts.items():
        respx.get(f"{SB}/projects/{ref}/{path}").mock(return_value=httpx.Response(200, json=answer))


def _droplet(id_: int, name: str, tags: list[str] | None = None) -> dict[str, Any]:
    return {
        "id": id_,
        "name": name,
        "tags": tags or [],
        "networks": {"v4": [{"type": "public", "ip_address": "2.3.4.5"}]},
    }


def _do_firewall(
    name: str,
    ports: str = "443",
    sources: list[str] | None = None,
    droplet_ids: list[int] | None = None,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "id": f"id-{name}",
        "name": name,
        "droplet_ids": droplet_ids or [],
        "tags": tags or [],
        "inbound_rules": [
            {"protocol": "tcp", "ports": ports, "sources": {"addresses": sources or WORLD}}
        ],
    }


@respx.mock
def test_digitalocean_flags_a_droplet_with_no_firewall() -> None:
    _do_api([_droplet(1, "web")], [])
    findings, data = digitalocean.check(TOKEN)
    found = _ids(findings)["cloud.digitalocean.no_firewall.1"]
    assert found.severity == Severity.medium
    assert data["droplets"] == [
        {
            "name": "web",
            "ip": "2.3.4.5",
            "firewalled": False,
            "backups": True,
            "allowed_ports": [],
            "allows_wide_range": False,
        }
    ]


@respx.mock
def test_digitalocean_counts_a_firewall_applied_by_tag() -> None:
    _do_api([_droplet(1, "web", ["prod"])], [_do_firewall("fw", tags=["prod"])])
    findings, data = digitalocean.check(TOKEN)
    assert findings == []
    assert data["droplets"][0]["firewalled"] is True


@respx.mock
def test_digitalocean_records_what_a_droplets_firewalls_allow_from_anywhere() -> None:
    web = _do_firewall("web", ports="80-81", droplet_ids=[1])
    ssh = _do_firewall("ssh", ports="22", sources=["10.0.0.1/32"], droplet_ids=[1])
    every = _do_firewall("open", ports="all", droplet_ids=[2])
    _do_api([_droplet(1, "web"), _droplet(2, "lab")], [web, ssh, every])
    first, second = digitalocean.check(TOKEN)[1]["droplets"]
    assert first["allowed_ports"] == [80, 81] and first["allows_wide_range"] is False
    assert second["allowed_ports"] == [] and second["allows_wide_range"] is True


@respx.mock
def test_digitalocean_flags_a_risky_port_open_to_the_world() -> None:
    _do_api([_droplet(1, "db")], [_do_firewall("fw", ports="5432", droplet_ids=[1])])
    findings, _ = digitalocean.check(TOKEN)
    assert "cloud.digitalocean.open_port.fw.5432" in _ids(findings)


@respx.mock
def test_digitalocean_is_happy_with_a_port_limited_to_one_address() -> None:
    _do_api(
        [_droplet(1, "db")],
        [_do_firewall("fw", ports="5432", sources=["1.2.3.4/32"], droplet_ids=[1])],
    )
    findings, _ = digitalocean.check(TOKEN)
    assert findings == []


@respx.mock
def test_digitalocean_says_once_when_every_port_is_open() -> None:
    _do_api([_droplet(1, "web")], [_do_firewall("fw", ports="0", droplet_ids=[1])])
    findings, _ = digitalocean.check(TOKEN)
    assert list(_ids(findings)) == ["cloud.digitalocean.all_ports.fw"]


@respx.mock
def test_digitalocean_flags_a_firewall_applied_to_nothing() -> None:
    _do_api(
        [_droplet(1, "web", ["prod"])], [_do_firewall("fw", droplet_ids=[1]), _do_firewall("old")]
    )
    findings, _ = digitalocean.check(TOKEN)
    assert _ids(findings)["cloud.digitalocean.unused_firewall.old"].severity == Severity.info
    assert "cloud.digitalocean.unused_firewall.fw" not in _ids(findings)


@respx.mock
def test_digitalocean_reads_every_page() -> None:
    next_url = f"{DO}/droplets?page=2&per_page=200"
    respx.get(f"{DO}/droplets").mock(
        side_effect=[
            httpx.Response(
                200, json={"droplets": [_droplet(1, "a")], "links": {"pages": {"next": next_url}}}
            ),
            httpx.Response(200, json={"droplets": [_droplet(2, "b")], "links": {}}),
        ]
    )
    respx.get(f"{DO}/firewalls").mock(
        return_value=httpx.Response(200, json={"firewalls": [], "links": {}})
    )
    _do_backups()
    _do_exposure()
    _, data = digitalocean.check(TOKEN)
    assert [d["name"] for d in data["droplets"]] == ["a", "b"]


@respx.mock
def test_digitalocean_only_reads_and_a_bad_token_says_so() -> None:
    respx.get(f"{DO}/droplets").mock(return_value=httpx.Response(401, json={}))
    with pytest.raises(CloudError, match="token"):
        digitalocean.check(TOKEN)
    assert {call.request.method for call in respx.calls} == {"GET"}


def _check(db: Session, provider: str = "hetzner") -> CloudCheck | None:
    enqueue(db, "cloud_check", {"provider": provider}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.expire_all()
    return db.get(CloudCheck, provider)


@respx.mock
def test_the_job_saves_findings_and_never_the_token(db: Session) -> None:
    _hetzner_api([_server("box", [])], [])
    set_setting(db, "hetzner_token", TOKEN)
    row = _check(db)
    assert row is not None and row.status == "done"
    assert row.findings[0]["check_id"] == "cloud.hetzner.no_firewall.box"
    assert row.checked_at is not None
    assert TOKEN not in str(row.findings) + str(row.data)


@respx.mock
def test_a_failed_check_keeps_the_last_good_results(db: Session) -> None:
    _hetzner_api([_server("box", [])], [])
    set_setting(db, "hetzner_token", TOKEN)
    _check(db)
    respx.get(f"{HC}/servers").mock(return_value=httpx.Response(401, json={}))
    row = _check(db)
    assert row is not None and row.status == "failed" and "token" in row.error
    assert row.findings  # still shown
    assert row.findings[0]["check_id"] == "cloud.hetzner.no_firewall.box"


@respx.mock
def test_new_issues_alert_but_the_first_check_stays_quiet(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    _hetzner_api([_server("a", [9])], [{"id": 9, "name": "web", "rules": []}])
    _check(db)
    assert db.scalar(select(Alert).where(Alert.kind == "cloud_new_issue")) is None
    _hetzner_api([_server("a", [9]), _server("b", [])], [{"id": 9, "name": "web", "rules": []}])
    _check(db)
    alert = db.scalar(select(Alert).where(Alert.kind == "cloud_new_issue"))
    assert alert is not None and "Hetzner" in alert.title


def test_daily_queue_runs_only_connected_providers_when_due(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    db.commit()
    queue_due_cloud_checks(db)
    queue_due_cloud_checks(db)  # not twice while one waits
    rows = list(db.scalars(select(Job).where(Job.kind == "cloud_check")))
    assert [j.payload["provider"] for j in rows] == ["hetzner"]


def test_a_recent_check_isnt_due_and_an_old_one_is(db: Session) -> None:
    set_setting(db, "hetzner_token", TOKEN)
    db.add(CloudCheck(provider="hetzner", status="done", checked_at=utcnow()))
    db.commit()
    queue_due_cloud_checks(db)
    assert db.scalar(select(Job).where(Job.kind == "cloud_check")) is None
    db.get(CloudCheck, "hetzner").checked_at = utcnow() - timedelta(hours=25)
    db.commit()
    queue_due_cloud_checks(db)
    assert db.scalar(select(Job).where(Job.kind == "cloud_check")) is not None


def test_cloud_route_lists_every_provider_and_only_set_or_not(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "cloudflare_token", TOKEN)
    db.commit()
    rows = {r["provider"]: r for r in c.get("/api/cloud").json()}
    assert set(rows) == set(PROVIDERS)
    assert rows["cloudflare"]["connected"] is True and rows["hetzner"]["connected"] is False
    assert TOKEN not in str(rows)


def test_run_check_needs_a_saved_key_and_queues_a_job(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert c.post("/api/cloud/hetzner/check").status_code == 409
    set_setting(db, "hetzner_token", TOKEN)
    db.commit()
    assert c.post("/api/cloud/hetzner/check").status_code == 202
    assert c.post("/api/cloud/hetzner/check").status_code == 202  # already queued: no second job
    assert len(list(db.scalars(select(Job).where(Job.kind == "cloud_check")))) == 1
    assert c.post("/api/cloud/nope/check").status_code == 404


def test_members_can_read_and_run_cloud_checks(db: Session) -> None:
    c = client()
    setup_admin(c)
    member, _ = invite_user(c, "m@example.com")
    assert member.get("/api/cloud").status_code == 200
