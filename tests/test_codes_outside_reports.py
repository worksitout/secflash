"""Tests for the hosting (SF-CLD), server (SF-SRV) and uptime (SF-UPT) codes: every check id the
cloud and server workers can emit has a code of its own (read from the sources, so a new check
fails here until it gets one), names after the stable prefix don't matter, the groups stay out of
reports, each code has our text, and the API and MCP send the code with the finding.
Uses: core.codes, app.services.report_rows, the worker sources, the API client. Used by: pytest.
"""

import json
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import App, CloudCheck, Finding, Server, ServerAudit
from app.services.findings import record_results
from app.services.projects import default_project
from app.services.report_rows import make_rows
from app.services.settings import set_setting
from core.codes import CODES, GROUPS, OTHER, by_code, group_for, resolve, row_code
from core.codes.export import render
from core.findings import Category, FindingIn, Severity
from tests.helpers import client, setup_admin
from tests.mcp_helpers import _call, _token
from worker.jobs.server.container_checks import CONTAINER_CHECKS
from worker.jobs.server.sshaudit import CHECK_IDS

ROOT = Path(__file__).resolve().parents[1]
OUTSIDE = ("CLD", "SRV", "UPT", "DET")
# A finding() or _finding() call's first argument, or a check_id= keyword: its text up to the
# first place a name or port goes in.
EMITTED = re.compile(r'(?:_?finding\(\s*|check_id=)f?"((?:cloud|server)\.[a-z0-9_.]*)')
# Supabase's security advisors, from splinter.sql and the database advisors page.
SUPABASE_KINDS = (
    "rls_disabled_in_public",
    "policy_exists_rls_disabled",
    "rls_enabled_no_policy",
    "sensitive_columns_exposed",
    "auth_users_exposed",
    "security_definer_view",
    "rls_references_user_metadata",
    "rls_policy_always_true",
    "permissive_rls_policy",
    "anon_security_definer_function_executable",
    "authenticated_security_definer_function_executable",
    "function_search_path_mutable",
    "insecure_queue_exposed_in_api",
    "materialized_view_in_api",
    "foreign_table_in_api",
    "public_bucket_allows_listing",
    "pg_graphql_anon_table_exposed",
    "pg_graphql_authenticated_table_exposed",
    "extension_in_public",
    "extension_versions_outdated",
    "unsupported_reg_types",
    "fkey_to_auth_unique",
    "auth_allow_anonymous_sign_ins",
    "auth_leaked_password_protection",
    "auth_insufficient_mfa_options",
)


def _emitted() -> set[str]:
    """What the cloud and server workers can emit, as ids with a made-up name where one goes."""
    out: set[str] = set()
    for folder in ("cloud", "server"):
        for path in (ROOT / "worker" / "jobs" / folder).glob("*.py"):
            for found in EMITTED.findall(path.read_text(encoding="utf-8")):
                out.add(found + "name" if found.endswith(".") else found)
    # These two end in a word from a table: the tables stand in for the made-up name.
    out -= {"server.container.name", "server.ssh_audit.name"}
    out |= {f"server.container.{c.flag}" for c in CONTAINER_CHECKS}
    out |= {f"server.ssh_audit.{name}" for name in CHECK_IDS.values()}
    return out


def test_the_source_scan_finds_the_known_checks() -> None:
    found = _emitted()
    assert len(found) > 35
    assert {
        "cloud.hetzner.no_firewall.name",
        "cloud.digitalocean.all_ports.name",
        "cloud.cloudflare.origin_exposed.name",
        "cloud.cloudflare.waf_off.name",
        "cloud.cloudflare.dns_only.name",
        "cloud.hetzner.backups_off.name",
        "cloud.hetzner.old_snapshot.name",
        "cloud.digitalocean.backups_off.name",
        "cloud.supabase.no_backup.name",
        "cloud.vercel.fork_protection.name",
        "server.memory_low",
        "server.port_open.name",
        "server.lynis.name",
        "server.container.privileged",
        "server.ssh_audit.cipher",
    } <= found


def test_every_cloud_and_server_check_has_a_code_of_its_own() -> None:
    others = set(OTHER.values())
    for cid in sorted(_emitted()):
        if cid == "cloud.supabase.name":  # the kind goes here; see the Supabase test below
            continue
        code = resolve(cid)
        assert code not in others, f"{cid} has no code of its own"
        assert code.group_code in ("CLD", "SRV"), cid


@pytest.mark.parametrize(
    ("check_id", "code"),
    [
        ("cloud.hetzner.no_firewall.web-1", "SF-CLD-101"),
        ("cloud.hetzner.open_port.main.5432", "SF-CLD-102"),
        ("cloud.hetzner.unused_firewall.old", "SF-CLD-103"),
        ("cloud.digitalocean.no_firewall.web-1", "SF-CLD-201"),
        ("cloud.digitalocean.no_firewall.387412", "SF-CLD-201"),  # the end may become an id
        ("cloud.digitalocean.all_ports.main", "SF-CLD-202"),
        ("cloud.digitalocean.open_port.main.6379", "SF-CLD-203"),
        ("cloud.digitalocean.unused_firewall.old", "SF-CLD-204"),
        ("cloud.cloudflare.ssl_mode.example.com", "SF-CLD-301"),
        ("cloud.cloudflare.always_https.example.com", "SF-CLD-302"),
        ("cloud.cloudflare.min_tls.example.com", "SF-CLD-303"),
        ("cloud.cloudflare.origin_exposed.direct.example.com", "SF-CLD-304"),
        ("cloud.cloudflare.waf_off.example.com", "SF-CLD-305"),
        ("cloud.cloudflare.dns_only.api.example.com", "SF-CLD-306"),
        ("cloud.cloudflare.no_rate_limit.example.com", "SF-CLD-307"),
        ("cloud.cloudflare.bot_fight_off.example.com", "SF-CLD-308"),
        ("cloud.cloudflare.dnssec_off.example.com", "SF-CLD-309"),
        ("cloud.cloudflare.security_level.example.com", "SF-CLD-310"),
        ("cloud.cloudflare.hsts_off.example.com", "SF-CLD-311"),
        ("cloud.hetzner.backups_off.web-1", "SF-CLD-104"),
        ("cloud.hetzner.volume_no_backup.data", "SF-CLD-105"),
        ("cloud.hetzner.old_snapshot.web-1", "SF-CLD-106"),
        ("cloud.digitalocean.backups_off.387412", "SF-CLD-205"),
        ("cloud.digitalocean.old_snapshot.387412", "SF-CLD-206"),
        ("cloud.supabase.no_backup.abcdefgh", "SF-CLD-525"),
        ("cloud.vercel.previews_public.shop", "SF-CLD-401"),
        ("cloud.vercel.fork_protection.shop", "SF-CLD-402"),
        ("cloud.vercel.directory_listing.shop", "SF-CLD-403"),
        ("cloud.github.branch_unprotected.acme/shop", "SF-CLD-601"),
        ("cloud.github.dependabot_alerts_off.acme/shop", "SF-CLD-602"),
        ("cloud.github.dependabot_updates_off.acme/shop", "SF-CLD-603"),
        ("cloud.github.secret_scanning_off.acme/shop", "SF-CLD-604"),
        ("cloud.github.push_protection_off.acme/shop", "SF-CLD-605"),
        ("cloud.github.code_scanning_off.acme/shop.js", "SF-CLD-606"),
        ("server.port_open.5432", "SF-SRV-101"),
        ("server.port_exposed.8080", "SF-SRV-102"),
        ("server.port_unexpected.4000", "SF-SRV-103"),
        ("server.port_ipv6_only.22", "SF-SRV-104"),
        ("server.bare_ip_site", "SF-SRV-105"),
        ("server.ssh_password_login", "SF-SRV-201"),
        ("server.ssh_audit.kex", "SF-SRV-202"),
        ("server.ssh_audit.hostkey", "SF-SRV-203"),
        ("server.ssh_audit.cipher", "SF-SRV-204"),
        ("server.ssh_audit.mac", "SF-SRV-205"),
        ("server.ssh_audit.cves", "SF-SRV-206"),
        ("server.ssh_hostkey_changed", "SF-SRV-207"),
        ("server.ssh_key_new", "SF-SRV-208"),
        ("server.account.uid0", "SF-SRV-301"),
        ("server.account.empty_password", "SF-SRV-302"),
        ("server.account.nopasswd", "SF-SRV-303"),
        ("server.account.docker_group", "SF-SRV-304"),
        ("server.container.privileged", "SF-SRV-401"),
        ("server.container.no_log_rotation", "SF-SRV-411"),
        ("server.reboot_needed", "SF-SRV-501"),
        ("server.os_eol", "SF-SRV-502"),
        ("server.package.openssl", "SF-SRV-503"),
        ("server.packages.other", "SF-SRV-504"),
        ("server.disk_full./var/lib/docker", "SF-SRV-601"),
        ("server.memory_low", "SF-SRV-602"),
        ("server.oom_kills", "SF-SRV-603"),
        ("server.aide.files_changed", "SF-SRV-701"),
        ("server.lynis.AUTH-9286", "SF-SRV-702"),
        ("server.lynis.unknown", "SF-SRV-702"),
        ("uptime.down", "SF-UPT-101"),
    ],
)
def test_check_ids_map_on_their_stable_prefix(check_id: str, code: str) -> None:
    assert resolve(check_id, "security").code == code


def test_each_supabase_advisor_kind_maps_with_a_catch_all() -> None:
    codes = {}
    for kind in SUPABASE_KINDS:
        code = resolve(f"cloud.supabase.{kind}.{kind}_public_orders")
        assert code.code.startswith("SF-CLD-5"), kind
        assert not code.catch_all, kind
        codes[kind] = code.code
    # The linter's name and the docs' name for the always-true policy are one kind.
    assert codes["rls_policy_always_true"] == codes["permissive_rls_policy"]
    assert len(set(codes.values())) == len(SUPABASE_KINDS) - 1
    new = resolve("cloud.supabase.brand_new_advisor.key")
    assert new.code == "SF-CLD-599" and new.catch_all
    # No project's name or key can turn into another provider's code.
    assert resolve("cloud.supabase.advisor.rls_disabled_in_public.").code == "SF-CLD-599"


def test_unknown_outside_ids_fall_back_to_their_group() -> None:
    assert resolve("cloud.brand_new.thing").code == "SF-CLD-099"
    assert resolve("server.brand_new").code == "SF-SRV-099"
    assert resolve("uptime.brand_new").code == "SF-UPT-099"
    assert resolve("brand.new", "uptime").code == "SF-UPT-099"


def test_ssl_and_domain_findings_keep_their_row_codes() -> None:
    """Uptime-category findings that were already classified don't move."""
    assert resolve("tls.invalid_cert", "uptime").code == "SF-SEC-204"
    assert resolve("tls.cert_expiring", "uptime").code == "SF-SEC-205"
    assert resolve("domain.expiring", "uptime").code == "SF-EML-201"


def test_the_groups_stay_out_of_reports() -> None:
    assert [g.code for g in GROUPS] == ["SEC", "EXP", "SPD", "EML"]
    assert row_code("uptime.down", "uptime") is None
    assert row_code("server.memory_low") is None
    assert row_code("cloud.hetzner.no_firewall.web") is None
    assert row_code("threat.package") is None
    assert row_code("detect.ssh_key") is None
    found = row_code("tls.invalid_cert", "uptime")
    assert found is not None and found.code == "SF-SEC-204"


def test_no_outside_code_can_be_passed_in_a_report() -> None:
    for c in CODES:
        if c.group_code in OUTSIDE:
            assert not c.passed and not c.sources, c.code


def test_every_outside_code_has_its_words() -> None:
    """Name, what it means, why, steps, false alarm and references, for all but the catch-alls."""
    exported = {c["code"]: c for c in json.loads(render())["codes"]}
    groups = {g.code for c in CODES if (g := group_for(c)) and g.code in OUTSIDE}
    assert groups == set(OUTSIDE)
    for c in CODES:
        if c.group_code not in OUTSIDE or c in OTHER.values():
            continue
        assert c.preset is not None, c.code
        assert c.preset.why and len(c.preset.steps) >= 2, c.code
        assert c.preset.false_alarm, c.code
        assert c.preset.refs, c.code
        # The tooltip is the first sentence of why: one short sentence.
        meaning = exported[c.code]["meaning"]
        assert meaning.endswith(".") and len(meaning) <= 160, f"{c.code}: {meaning}"
        assert len(c.preset.why) > len(meaning), f"{c.code}: why only repeats the meaning"


def test_outside_catch_alls_read_well() -> None:
    by = {c["code"]: c for c in json.loads(render())["codes"]}
    assert by["SF-UPT-099"]["meaning"].startswith("An uptime finding")
    assert by["SF-SRV-099"]["meaning"].startswith("A server finding")


def test_new_groups_reach_the_dashboard_catalogue() -> None:
    data = json.loads(render())
    groups = {g["code"]: g for g in data["groups"]}
    assert set(OUTSIDE) <= set(groups)
    assert [s["number"] for s in groups["SRV"]["subgroups"]] == [100, 200, 300, 400, 500, 600, 700]
    assert by_code("SF-SRV-101") is not None


def _finding(check_id: str = "cloud.hetzner.no_firewall.web-1") -> dict[str, Any]:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=Severity.medium,
        title="Server web-1 has no Hetzner firewall",
        location="hetzner:web-1",
    ).model_dump(mode="json")


def test_cloud_api_sends_the_code(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "hetzner_token", "secret-token-value")
    kept = _finding("cloud.hetzner.unused_firewall.old")
    db.add(CloudCheck(provider="hetzner", status="done", findings=[_finding(), kept]))
    db.commit()
    mark = {"scope": "cloud:hetzner", "check_id": kept["check_id"], "location": kept["location"]}
    assert c.post("/api/expected", json={**mark, "expected": True}).status_code == 200
    row = next(r for r in c.get("/api/cloud").json() if r["provider"] == "hetzner")
    assert [f["code"] for f in row["findings"]] == ["SF-CLD-101"]
    assert [f["code"] for f in row["expected"]] == ["SF-CLD-103"]


def test_server_audit_api_sends_the_code(db: Session) -> None:
    c = client()
    setup_admin(c)
    server = Server(name="web", host="web.example.com")
    db.add(server)
    db.commit()
    kept = {**_finding("server.ssh_key_new"), "location": "web.example.com"}
    db.add(
        ServerAudit(
            server_id=server.id, status="done", findings=[_finding("server.memory_low"), kept]
        )
    )
    db.commit()
    mark = {
        "scope": f"server:{server.id}",
        "check_id": kept["check_id"],
        "location": kept["location"],
    }
    assert c.post("/api/expected", json={**mark, "expected": True}).status_code == 200
    audit = c.get(f"/api/servers/{server.id}/audits/latest").json()
    assert [f["code"] for f in audit["findings"]] == ["SF-SRV-602"]
    assert [f["code"] for f in audit["expected"]] == ["SF-SRV-208"]


def test_mcp_sends_the_code_for_servers_and_hosting(db: Session, mcp_http: TestClient) -> None:
    c, token, _ = _token("read")
    server = Server(name="web", host="web.example.com")
    db.add(server)
    db.commit()
    kept = {**_finding("server.ssh_key_new"), "location": "web.example.com"}
    db.add(
        ServerAudit(server_id=server.id, status="done", findings=[_finding("server.os_eol"), kept])
    )
    db.add(CloudCheck(provider="hetzner", status="done", findings=[_finding()]))
    set_setting(db, "hetzner_token", "secret-token-value")
    db.commit()
    mark = {
        "scope": f"server:{server.id}",
        "check_id": kept["check_id"],
        "location": kept["location"],
    }
    assert c.post("/api/expected", json={**mark, "expected": True}).status_code == 200

    ok, posture = _call(mcp_http, token, "get_servers", server_id=server.id)
    assert ok
    assert [f["code"] for f in posture["audit"]["findings"]] == ["SF-SRV-502"]
    assert [f["code"] for f in posture["audit"]["expected"]] == ["SF-SRV-208"]
    ok, out = _call(mcp_http, token, "get_servers")
    assert ok
    cloud = next(r for r in out["cloud"]["untrusted_content"] if r["provider"] == "hetzner")
    assert [f["code"] for f in cloud["findings"]] == ["SF-CLD-101"]


def test_uptime_issue_has_a_code_but_no_report_row(db: Session) -> None:
    app = App(
        project_id=default_project(db).id,
        name="Shop",
        url="https://shop.example",
        host="shop.example",
        status="active",
    )
    db.add(app)
    db.commit()
    record_results(
        db,
        app,
        "uptime",
        [
            FindingIn(
                check_id="uptime.down",
                category=Category.uptime,
                severity=Severity.critical,
                title="App is down",
                location="https://shop.example/",
            )
        ],
    )
    db.commit()
    c = client()
    setup_admin(c)
    items = c.get("/api/issues").json()["items"]
    assert [i["code"] for i in items] == ["SF-UPT-101"]
    assert make_rows(list(db.query(Finding).all())) == []
