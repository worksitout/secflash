"""Tests for Cloudflare's protection checks through a fake API: managed WAF rules (a 404 means none,
and Free isn't blamed), rate limiting, Bot Fight Mode, DNSSEC, security level, HSTS and records that
go around the proxy without repeating "origin exposed". A part the token may not read says "needs
more permission", keeps its last finding and lets the rest run.

Uses: worker.jobs.cloud.cloudflare, app.routes.cloud, respx, tests.test_cloud_providers.
Used by: pytest.
"""

from typing import Any

import pytest
import respx
from sqlalchemy.orm import Session

from app.services.settings import set_setting
from core.findings import Severity
from tests.helpers import client, setup_admin
from tests.test_cloud_providers import CF_RULE, GOOD, TOKEN, _cf_api, _cf_part, _check, _ids
from worker.jobs.cloud import cloudflare

WAF = "rulesets/phases/http_request_firewall_managed/entrypoint"
RATE = "rulesets/phases/http_ratelimit/entrypoint"
ZONE = "example.com"


def _record(
    name: str, content: str, proxied: bool, kind: str = "A", proxiable: bool = True
) -> dict[str, Any]:
    return {
        "type": kind,
        "name": name,
        "content": content,
        "proxied": proxied,
        "proxiable": proxiable,
    }


SITE = _record(ZONE, "1.1.1.1", True)


def _found() -> dict[str, Any]:
    return _ids(cloudflare.check(TOKEN)[0])


@respx.mock
def test_a_missing_ruleset_means_none_is_set_up_and_free_isnt_blamed() -> None:
    _cf_api(GOOD, [SITE], plan="free")
    _cf_part(WAF, None, status=404)
    f = _found()[f"cloud.cloudflare.waf_off.{ZONE}"]
    assert f.severity == Severity.info
    assert "Free" in f.summary and "Nothing more is needed on Free" in f.fix


@respx.mock
def test_a_paid_zone_with_no_managed_rules_is_medium() -> None:
    _cf_api(GOOD, [SITE], plan="pro")
    _cf_part(WAF, {"rules": [{**CF_RULE, "enabled": False}, {"action": "block"}]})
    f = _found()[f"cloud.cloudflare.waf_off.{ZONE}"]
    assert f.severity == Severity.medium and "Free" not in f.summary


@respx.mock
def test_a_zone_with_no_rate_limiting_rule_is_noted() -> None:
    _cf_api(GOOD, [SITE])
    _cf_part(RATE, None, status=404)
    found = _found()
    assert found[f"cloud.cloudflare.no_rate_limit.{ZONE}"].severity == Severity.info
    assert f"cloud.cloudflare.waf_off.{ZONE}" not in found


@respx.mock
@pytest.mark.parametrize(
    ("config", "flagged"),
    [
        ({"fight_mode": False}, True),
        ({"fight_mode": True}, False),
        ({"fight_mode": False, "sbfm_definitely_automated": "block"}, False),
        ({"enable_js": True}, False),  # Enterprise Bot Management has no fight mode to read
    ],
)
def test_bot_fight_mode_off_is_noted(config: dict[str, Any], flagged: bool) -> None:
    _cf_api(GOOD, [SITE])
    _cf_part("bot_management", config)
    assert (f"cloud.cloudflare.bot_fight_off.{ZONE}" in _found()) is flagged


@respx.mock
def test_dnssec_off_is_noted_and_a_pending_one_isnt() -> None:
    _cf_api(GOOD, [SITE])
    _cf_part("dnssec", {"status": "disabled"})
    assert _found()[f"cloud.cloudflare.dnssec_off.{ZONE}"].severity == Severity.info
    _cf_part("dnssec", {"status": "pending"})
    assert _found() == {}


@respx.mock
def test_a_partial_zone_isnt_asked_for_dnssec() -> None:
    _cf_api(GOOD, [SITE], kind="partial")
    _cf_part("dnssec", {"status": "disabled"})
    assert _found() == {}
    assert not any("dnssec" in str(call.request.url) for call in respx.calls)


@respx.mock
def test_security_level_and_hsts_come_from_the_settings_call() -> None:
    hsts = {"strict_transport_security": {"enabled": False, "max_age": 0}}
    _cf_api({**GOOD, "security_level": "essentially_off", "security_header": hsts}, [SITE])
    found = _found()
    level = found[f"cloud.cloudflare.security_level.{ZONE}"]
    assert level.severity == Severity.info and "Essentially Off" in level.title
    assert found[f"cloud.cloudflare.hsts_off.{ZONE}"].severity == Severity.info


@respx.mock
def test_a_normal_level_and_hsts_on_are_quiet() -> None:
    hsts = {"strict_transport_security": {"enabled": True, "max_age": 31536000}}
    _cf_api({**GOOD, "security_level": "medium", "security_header": hsts}, [SITE])
    assert _found() == {}


@respx.mock
def test_a_record_around_the_proxy_is_flagged_once_and_never_twice() -> None:
    _cf_api(
        GOOD,
        [
            SITE,
            _record(f"api.{ZONE}", "9.9.9.9", False),
            _record(f"api.{ZONE}", "2001:db8::1", False, kind="AAAA"),
            _record(f"direct.{ZONE}", "1.1.1.1", False),  # the origin: its own finding
            _record(f"mail.{ZONE}", "8.8.8.8", False),
            _record(ZONE, f"mail.{ZONE}", False, kind="MX", proxiable=False),
            _record(f"vpn.{ZONE}", "10.0.0.1", False, proxiable=False),
        ],
    )
    findings, _ = cloudflare.check(TOKEN)
    ids = [f.check_id for f in findings]
    assert ids.count(f"cloud.cloudflare.dns_only.api.{ZONE}") == 1
    assert _ids(findings)[f"cloud.cloudflare.dns_only.api.{ZONE}"].severity == Severity.medium
    assert f"cloud.cloudflare.origin_exposed.direct.{ZONE}" in ids
    assert f"cloud.cloudflare.dns_only.direct.{ZONE}" not in ids
    assert f"cloud.cloudflare.dns_only.mail.{ZONE}" not in ids
    assert f"cloud.cloudflare.dns_only.vpn.{ZONE}" not in ids


@respx.mock
def test_two_records_with_one_name_on_the_origin_are_one_finding() -> None:
    _cf_api(
        GOOD,
        [
            SITE,
            _record(f"www.{ZONE}", "2.2.2.2", True),
            _record(f"direct.{ZONE}", "1.1.1.1", False),
            _record(f"direct.{ZONE}", "2.2.2.2", False),
        ],
    )
    ids = [f.check_id for f in cloudflare.check(TOKEN)[0]]
    assert ids.count(f"cloud.cloudflare.origin_exposed.direct.{ZONE}") == 1


@respx.mock
def test_a_zone_that_proxies_nothing_gets_no_proxy_findings() -> None:
    _cf_api({**GOOD, "security_level": "low"}, [_record(ZONE, "9.9.9.9", False)])
    _cf_part(WAF, None, status=404)
    _cf_part(RATE, None, status=404)
    _cf_part("bot_management", {"fight_mode": False})
    assert _found() == {}
    assert not any("rulesets" in str(call.request.url) for call in respx.calls)


@respx.mock
def test_a_missing_permission_skips_one_part_and_the_rest_still_runs() -> None:
    _cf_api({**GOOD, "ssl": "flexible"}, [SITE])
    _cf_part(WAF, None, status=403)
    _cf_part(RATE, None, status=403)
    _cf_part("bot_management", {"fight_mode": False})
    findings, data = cloudflare.check(TOKEN)
    found = _ids(findings)
    assert f"cloud.cloudflare.ssl_mode.{ZONE}" in found
    assert f"cloud.cloudflare.bot_fight_off.{ZONE}" in found
    assert f"cloud.cloudflare.waf_off.{ZONE}" not in found
    assert {(p["check"], p["needs"]) for p in data["skipped"]} == {
        ("WAF managed rules", "Zone WAF: Read"),
        ("Rate limiting rules", "Zone WAF: Read"),
    }
    assert {call.request.method for call in respx.calls} == {"GET"}


@respx.mock
def test_a_part_that_lost_its_permission_keeps_its_finding_and_says_so(db: Session) -> None:
    c = client()
    setup_admin(c)
    # The zone is an app already, so it isn't also reported as missing from SecFlash.
    assert c.post("/api/apps", json={"url": f"https://{ZONE}"}).status_code == 201
    set_setting(db, "cloudflare_token", TOKEN)
    _cf_api(GOOD, [SITE], plan="pro")
    _cf_part(WAF, None, status=404)
    _cf_part("bot_management", {"fight_mode": False})
    row = _check(db, "cloudflare")
    assert row is not None and len(row.findings) == 2
    _cf_part(WAF, None, status=403)  # the permission went: unknown now, not fixed
    _cf_part("bot_management", {"fight_mode": True})  # this one really was fixed
    row = _check(db, "cloudflare")
    assert row is not None and row.status == "done"
    assert [f["check_id"] for f in row.findings] == [f"cloud.cloudflare.waf_off.{ZONE}"]
    shown = next(r for r in c.get("/api/cloud").json() if r["provider"] == "cloudflare")
    assert shown["skipped"] == [{"check": "WAF managed rules", "needs": "Zone WAF: Read"}]
    assert [f["code"] for f in shown["findings"]] == ["SF-CLD-305"]


def test_a_provider_never_checked_has_nothing_skipped(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert all(r["skipped"] == [] for r in c.get("/api/cloud").json())
