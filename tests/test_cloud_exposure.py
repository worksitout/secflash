"""Tests for the exposure checks through fake APIs: Hetzner (a load balancer on plain HTTP, no
delete protection, an unassigned primary IP), DigitalOcean (a database with no trusted sources, a
load balancer on plain HTTP, Kubernetes settings, a Space that lists its files, an unused reserved
IP or volume), Cloudflare (a public R2 bucket) and Supabase (a public bucket, an open database, SSL
not enforced). Also that a part the token can't read, or that answers oddly, never fails the rest,
that only GET is sent, and that no connection detail of a database is kept.

Uses: worker.jobs.cloud (hetzner, digitalocean, cloudflare, supabase), respx,
tests.test_cloud_providers. Used by: pytest.
"""

from typing import Any

import httpx
import respx

from core.codes import resolve
from core.findings import Severity
from tests.test_cloud_providers import (
    CF,
    DO,
    GOOD,
    HC,
    SB,
    TOKEN,
    _cf_api,
    _do_api,
    _do_exposure,
    _do_firewall,
    _droplet,
    _hetzner_api,
    _ids,
    _sb_settings,
    _server,
)
from worker.jobs.cloud import cloudflare, digitalocean, hetzner, supabase

FIREWALL = {"id": 9, "name": "web", "rules": []}
SPACE = "files.ams3.digitaloceanspaces.com"


def _hetzner(**more: list[dict[str, Any]]) -> dict[str, Any]:
    server = {**_server("box", [9]), "protection": {"delete": True}}
    _hetzner_api([server], [FIREWALL], **more)
    return _ids(hetzner.check(TOKEN)[0])


@respx.mock
def test_hetzner_flags_a_load_balancer_that_answers_plain_http() -> None:
    plain = {"name": "lb-old", "services": [{"protocol": "http", "listen_port": 80}]}
    safe = {
        "name": "lb-new",
        "services": [{"protocol": "https", "listen_port": 443, "http": {"redirect_http": True}}],
    }
    found = _hetzner(load_balancers=[plain, safe])
    assert list(found) == ["cloud.hetzner.lb_plain_http.lb-old"]
    assert found["cloud.hetzner.lb_plain_http.lb-old"].severity == Severity.medium


@respx.mock
def test_hetzner_notes_what_has_no_delete_protection() -> None:
    server = {**_server("box", [9]), "protection": {"delete": False}}
    volume = {"id": 5, "name": "spare", "server": None, "protection": {"delete": False}}
    networks = [
        {"name": "inner", "protection": {"delete": False}},
        {"name": "guarded", "protection": {"delete": True}},
    ]
    _hetzner_api([server], [FIREWALL], volumes=[volume], networks=networks)
    found = _ids(hetzner.check(TOKEN)[0])
    assert set(found) == {
        "cloud.hetzner.no_delete_protection.server.box",
        "cloud.hetzner.no_delete_protection.volume.spare",
        "cloud.hetzner.no_delete_protection.network.inner",
    }
    assert {f.severity for f in found.values()} == {Severity.info}


@respx.mock
def test_hetzner_notes_a_primary_ip_assigned_to_nothing() -> None:
    addresses = [
        {"id": 1, "name": "spare-ip", "ip": "203.0.113.9", "assignee_id": None},
        {"id": 2, "name": "used-ip", "ip": "203.0.113.10", "assignee_id": 1},
    ]
    found = _hetzner(primary_ips=addresses)
    assert list(found) == ["cloud.hetzner.unused_ip.spare-ip"]
    assert "203.0.113.9" in found["cloud.hetzner.unused_ip.spare-ip"].title


@respx.mock
def test_a_hetzner_part_that_answers_oddly_is_named_and_the_rest_runs() -> None:
    _hetzner_api([_server("box", [])], [])
    respx.get(f"{HC}/load_balancers").mock(return_value=httpx.Response(500, json={}))
    findings, data = hetzner.check(TOKEN)
    assert "cloud.hetzner.no_firewall.box" in _ids(findings)
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [("Load balancers", "")]
    assert {call.request.method for call in respx.calls} == {"GET"}


def _digitalocean(**lists: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
    """One Droplet behind a harmless firewall, so only exposure findings can show."""
    _do_api([_droplet(1, "web")], [_do_firewall("fw", droplet_ids=[1])])
    _do_exposure(**lists)
    findings, data = digitalocean.check(TOKEN)
    return _ids(findings), data


def _trusted(db_id: str, rules: list[dict[str, Any]]) -> None:
    respx.get(f"{DO}/databases/{db_id}/firewall").mock(
        return_value=httpx.Response(200, json={"rules": rules})
    )


@respx.mock
def test_digitalocean_flags_a_database_with_no_trusted_sources() -> None:
    secret = "postgres://doadmin:hunter2@db.example"
    _trusted("d1", [])
    _trusted("d2", [{"type": "droplet", "value": "1"}])
    stores = [
        {"id": "d1", "name": "main", "connection": {"uri": secret, "password": "hunter2"}},
        {"id": "d2", "name": "locked"},
    ]
    found, data = _digitalocean(databases=stores)
    assert list(found) == ["cloud.digitalocean.db_no_trusted_sources.d1"]
    f = found["cloud.digitalocean.db_no_trusted_sources.d1"]
    assert f.severity == Severity.medium and f.location == "digitalocean:main"
    assert "hunter2" not in str(f.model_dump()) + str(data)


@respx.mock
def test_digitalocean_flags_a_load_balancer_that_answers_plain_http() -> None:
    http, https = {"entry_protocol": "http"}, {"entry_protocol": "https"}
    balancers = [
        {"id": "a", "name": "plain", "redirect_http_to_https": False, "forwarding_rules": [http]},
        {"id": "b", "name": "sent-on", "redirect_http_to_https": True, "forwarding_rules": [http]},
        {"id": "c", "name": "tls", "redirect_http_to_https": False, "forwarding_rules": [https]},
    ]
    found, _ = _digitalocean(load_balancers=balancers)
    assert list(found) == ["cloud.digitalocean.lb_plain_http.a"]


@respx.mock
def test_digitalocean_flags_kubernetes_settings_and_doesnt_guess() -> None:
    clusters = [
        {
            "id": "k1",
            "name": "prod",
            "auto_upgrade": False,
            "control_plane_firewall": {"enabled": False},
        },
        {
            "id": "k2",
            "name": "good",
            "auto_upgrade": True,
            "control_plane_firewall": {"enabled": True},
        },
        {"id": "k3", "name": "old-api"},  # neither field: nothing is said
    ]
    found, _ = _digitalocean(kubernetes_clusters=clusters)
    assert set(found) == {
        "cloud.digitalocean.k8s_no_auto_upgrade.k1",
        "cloud.digitalocean.k8s_open_control_plane.k1",
    }


@respx.mock
def test_digitalocean_flags_a_space_that_lists_its_files() -> None:
    listing = b'<?xml version="1.0"?><ListBucketResult><Contents><Key>backup.sql</Key>'
    respx.get(f"https://{SPACE}/").mock(return_value=httpx.Response(200, content=listing))
    respx.get("https://shut.ams3.digitaloceanspaces.com/").mock(
        return_value=httpx.Response(403, content=b"<Error><Code>AccessDenied</Code></Error>")
    )
    endpoints = [
        {"origin": SPACE},
        {"origin": "shut.ams3.digitaloceanspaces.com"},
        {"origin": "evil.example"},  # not a Space: never asked
    ]
    found, _ = _digitalocean(endpoints=endpoints)
    assert list(found) == [f"cloud.digitalocean.space_lists_files.{SPACE}"]
    f = found[f"cloud.digitalocean.space_lists_files.{SPACE}"]
    assert f.severity == Severity.medium and "backup.sql" not in str(f.model_dump())
    assert not any(call.request.url.host == "evil.example" for call in respx.calls)


@respx.mock
def test_a_space_that_cant_be_asked_keeps_its_finding_and_fails_nothing() -> None:
    respx.get(f"https://{SPACE}/").mock(side_effect=httpx.ConnectError("no route"))
    found, data = _digitalocean(endpoints=[{"origin": SPACE}])
    assert found == {}
    assert data["skipped"] == [
        {
            "check": "Spaces file listing",
            "needs": "",
            "ids": [f"cloud.digitalocean.space_lists_files.{SPACE}"],
        }
    ]


@respx.mock
def test_digitalocean_notes_an_unused_reserved_ip_and_volume() -> None:
    addresses = [
        {"ip": "203.0.113.5", "droplet": None},
        {"ip": "203.0.113.6", "droplet": {"id": 1}},
    ]
    disks = [
        {"id": "v1", "name": "old-data", "droplet_ids": []},
        {"id": "v2", "name": "in-use", "droplet_ids": [1]},
    ]
    found, _ = _digitalocean(reserved_ips=addresses, volumes=disks)
    assert set(found) == {
        "cloud.digitalocean.unused_ip.203.0.113.5",
        "cloud.digitalocean.unused_volume.v1",
    }
    assert {f.severity for f in found.values()} == {Severity.info}


@respx.mock
def test_a_digitalocean_token_without_a_scope_names_it_and_checks_the_rest() -> None:
    _do_api([_droplet(1, "web")], [])
    respx.get(f"{DO}/databases").mock(return_value=httpx.Response(403, json={}))
    respx.get(f"{DO}/kubernetes/clusters").mock(return_value=httpx.Response(403, json={}))
    findings, data = digitalocean.check(TOKEN)
    assert list(_ids(findings)) == ["cloud.digitalocean.no_firewall.1"]
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("Database trusted sources", "database:read"),
        ("Kubernetes clusters", "kubernetes:read"),
    ]
    assert {call.request.method for call in respx.calls} == {"GET"}


def _r2(buckets: list[str], managed: dict[str, bool], custom: dict[str, list[bool]]) -> None:
    """One account (through the zone) with these buckets, their r2.dev switch and own domains."""
    base = f"{CF}/accounts/acc1/r2/buckets"
    respx.get(base).mock(
        return_value=httpx.Response(
            200, json={"result": {"buckets": [{"name": b} for b in buckets]}}
        )
    )
    for name in buckets:
        respx.get(f"{base}/{name}/domains/managed").mock(
            return_value=httpx.Response(200, json={"result": {"enabled": managed.get(name, False)}})
        )
        domains = [{"domain": f"{name}.example.com", "enabled": on} for on in custom.get(name, [])]
        respx.get(f"{base}/{name}/domains/custom").mock(
            return_value=httpx.Response(200, json={"result": {"domains": domains}})
        )


def _cf_account() -> None:
    _cf_api(GOOD, [])
    respx.get(f"{CF}/accounts").mock(
        return_value=httpx.Response(200, json={"result": [{"id": "acc1", "name": "a@b.example"}]})
    )
    for path in ("members", "tokens", "pages/projects"):  # nothing to say about any of them
        respx.get(f"{CF}/accounts/acc1/{path}").mock(
            return_value=httpx.Response(200, json={"result": []})
        )


@respx.mock
def test_cloudflare_flags_public_r2_buckets_by_how_they_are_public() -> None:
    _cf_account()
    _r2(["dev", "site", "private"], {"dev": True}, {"site": [True], "private": [False]})
    findings, data = cloudflare.check(TOKEN)
    found = _ids(findings)
    assert set(found) == {"cloud.cloudflare.r2_public.dev", "cloud.cloudflare.r2_public.site"}
    assert found["cloud.cloudflare.r2_public.dev"].severity == Severity.medium
    assert found["cloud.cloudflare.r2_public.site"].severity == Severity.info
    assert "a@b.example" not in str([f.model_dump() for f in findings]) + str(data)


@respx.mock
def test_a_cloudflare_token_without_r2_says_so_and_an_account_without_r2_is_quiet() -> None:
    _cf_account()
    respx.get(f"{CF}/accounts/acc1/r2/buckets").mock(return_value=httpx.Response(403, json={}))
    findings, data = cloudflare.check(TOKEN)
    assert findings == []
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("R2 buckets", "Workers R2 Storage: Read")
    ]
    respx.get(f"{CF}/accounts/acc1/r2/buckets").mock(return_value=httpx.Response(404, json={}))
    findings, data = cloudflare.check(TOKEN)
    assert findings == [] and data["skipped"] == []


def _supabase(**answers: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    _sb_settings(**answers)
    respx.get(f"{SB}/projects").mock(
        return_value=httpx.Response(200, json=[{"id": "abc", "name": "shop"}])
    )
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(200, json={"lints": []})
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(200, json={"pitr_enabled": True, "backups": []})
    )
    findings, data = supabase.check(TOKEN)
    return _ids(findings), data


@respx.mock
def test_supabase_is_quiet_on_a_locked_down_project() -> None:
    assert _supabase()[0] == {}


@respx.mock
def test_supabase_flags_a_public_storage_bucket() -> None:
    buckets = [{"name": "avatars", "public": True}, {"name": "invoices", "public": False}]
    found, _ = _supabase(buckets=buckets)
    assert list(found) == ["cloud.supabase.public_bucket.abc.avatars"]
    assert found["cloud.supabase.public_bucket.abc.avatars"].severity == Severity.medium


@respx.mock
def test_supabase_flags_a_database_open_to_any_address() -> None:
    open_ = {"config": {"dbAllowedCidrs": ["0.0.0.0/0"], "dbAllowedCidrsV6": ["::/0"]}}
    found, _ = _supabase(network=open_)
    f = found["cloud.supabase.db_open.abc"]
    assert f.severity == Severity.medium and "any address" in f.title


@respx.mock
def test_supabase_only_notes_an_empty_address_list_and_skips_a_missing_one() -> None:
    found, _ = _supabase(network={"config": {"dbAllowedCidrs": []}})
    f = found["cloud.supabase.db_open.abc"]
    assert f.severity == Severity.info and "may mean" in f.summary
    assert _supabase(network={"entitlement": "disallowed"})[0] == {}


@respx.mock
def test_supabase_flags_ssl_not_enforced_and_doesnt_guess() -> None:
    found, _ = _supabase(ssl={"currentConfig": {"database": False}})
    assert list(found) == ["cloud.supabase.ssl_not_enforced.abc"]
    assert _supabase(ssl={})[0] == {}


@respx.mock
def test_a_supabase_token_without_the_new_permissions_names_each() -> None:
    _sb_settings()
    for path in ("storage/buckets", "network-restrictions", "ssl-enforcement"):
        respx.get(f"{SB}/projects/abc/{path}").mock(return_value=httpx.Response(403, json={}))
    respx.get(f"{SB}/projects").mock(
        return_value=httpx.Response(200, json=[{"id": "abc", "name": "shop"}])
    )
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(200, json={"lints": []})
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(200, json={"pitr_enabled": True, "backups": []})
    )
    findings, data = supabase.check(TOKEN)
    assert findings == []
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("Storage buckets", "Storage: Read"),
        ("Database network restrictions", "Network Restrictions: Read"),
        ("Database SSL enforcement", "SSL Enforcement: Read"),
    ]
    assert {call.request.method for call in respx.calls} == {"GET"}


def test_each_exposure_check_has_its_own_code() -> None:
    codes = {
        "cloud.hetzner.lb_plain_http.lb": "SF-CLD-107",
        "cloud.hetzner.no_delete_protection.server.box": "SF-CLD-108",
        "cloud.hetzner.unused_ip.spare": "SF-CLD-109",
        "cloud.digitalocean.db_no_trusted_sources.d1": "SF-CLD-207",
        "cloud.digitalocean.lb_plain_http.a": "SF-CLD-208",
        "cloud.digitalocean.k8s_no_auto_upgrade.k1": "SF-CLD-209",
        "cloud.digitalocean.k8s_open_control_plane.k1": "SF-CLD-210",
        f"cloud.digitalocean.space_lists_files.{SPACE}": "SF-CLD-211",
        "cloud.digitalocean.unused_ip.203.0.113.5": "SF-CLD-212",
        "cloud.digitalocean.unused_volume.v1": "SF-CLD-213",
        "cloud.cloudflare.r2_public.dev": "SF-CLD-312",
        "cloud.supabase.public_bucket.abc.avatars": "SF-CLD-526",
        "cloud.supabase.db_open.abc": "SF-CLD-527",
        "cloud.supabase.ssl_not_enforced.abc": "SF-CLD-528",
    }
    for check_id, code in codes.items():
        assert resolve(check_id, "security").code == code
