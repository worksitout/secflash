"""Tests for the shipped labels: what a cookie is for and who sets it (Open Cookie Database), which
network owns an address (DB-IP's ASN data), whether an address is a CDN's, a firewall service's or
a cloud's (cdncheck's ranges), and the attack surface finding for a name that shows the server
behind a CDN (SF-SEC-311). Pure functions on the data the checks already have; no network.

Uses: worker.jobs (cookie_names, page_findings, geo, cdn_ranges, surface_names, surface_origin,
dangling_dns), core.codes, respx. Used by: pytest.
"""

from typing import Any

import httpx
import pytest
import respx

from core.codes import resolve
from worker.jobs import cdn_ranges, geo, page_findings, surface_names
from worker.jobs.cookie_names import cookie_info, cookie_label
from worker.jobs.dangling_dns import DanglingResult, HostCheck
from worker.jobs.surface_origin import origin_findings

PAGE = "https://shop.example.com/"
APP = "shop.example.com"


def cookie(name: str, domain: str) -> dict[str, Any]:
    return {"name": name, "domain": domain, "secure": True, "httpOnly": True, "sameSite": "Lax"}


def test_cookie_names_exact_and_by_prefix() -> None:
    assert cookie_info("_ga") == {
        "product": "Google Analytics",
        "purpose": "Analytics",
        "company": "Google",
    }
    assert cookie_info("_ga_ABC123")["product"] == "Google Analytics"  # type: ignore[index]
    assert cookie_info("_fbp")["purpose"] == "Marketing"  # type: ignore[index]
    assert cookie_info("my_own_cookie") is None
    # Two-letter prefixes in the list ("CT") would match anything: they only match exactly.
    assert cookie_info("CTX_session") is None
    assert cookie_label("_gid") == {"product": "Google Analytics", "used_for": "analytics"}
    assert cookie_label("nothing_known") == {}


def test_third_party_cookies_say_what_they_are_for() -> None:
    cookies = [cookie("IDE", ".doubleclick.net"), cookie("session", APP)]
    (f,) = [
        f
        for f in page_findings.cookie_findings(PAGE, PAGE, APP, cookies)
        if f.check_id == "cookies.third_party_before_consent"
    ]
    assert f.title == "1 third-party cookies set before any consent"
    (row,) = f.evidence["cookies"]
    assert row["set_by"] == "Google" and row["used_for"] == "marketing and ads"
    assert "What they are for: 1 for marketing and ads." in (f.summary or "")


def test_ad_and_analytics_cookies_on_your_own_domain_count_too() -> None:
    cookies = [cookie("_ga", ".example.com"), cookie("_fbp", ".example.com")]
    cookies.append(cookie("session", APP))  # your own login cookie is not counted
    (f,) = [
        f
        for f in page_findings.cookie_findings(PAGE, PAGE, APP, cookies)
        if f.check_id == "cookies.third_party_before_consent"
    ]
    assert f.title == "2 cookies from other companies set before any consent"
    assert "2 of them are on your own domain, put there by Facebook and Google Analytics." in (
        f.summary or ""
    )
    assert [r["name"] for r in f.evidence["cookies"]] == ["_ga", "_fbp"]
    assert resolve(f.check_id).code == "SF-SEC-502"  # type: ignore[union-attr]


def test_only_your_own_cookies_raise_nothing() -> None:
    cookies = [cookie("session", APP), cookie("PHPSESSID", APP)]  # PHPSESSID: site features
    found = page_findings.cookie_findings(PAGE, PAGE, APP, cookies)
    assert not [f for f in found if f.check_id == "cookies.third_party_before_consent"]


def test_network_of_an_address(monkeypatch: pytest.MonkeyPatch) -> None:
    assert geo.network("8.8.8.8") is None  # no database in the test's data folder
    records = {
        "8.8.8.8": {
            "autonomous_system_number": 15169,
            "autonomous_system_organization": "Google LLC",
        },
        "10.0.0.1": {"autonomous_system_number": 0},
    }
    monkeypatch.setattr(geo, "_record", lambda path, ip: records.get(ip))
    assert geo.network("8.8.8.8") == "Google LLC"
    assert geo.network("10.0.0.1") is None


@respx.mock
def test_the_monthly_download_asks_for_both_databases() -> None:
    country = respx.get(url__regex=r".*dbip-country-lite-.*").mock(return_value=httpx.Response(404))
    asn = respx.get(url__regex=r".*dbip-asn-lite-.*").mock(return_value=httpx.Response(404))
    assert geo.refresh_geo_db(now=1_800_000_000.0) is False
    assert country.call_count == 2 and asn.call_count == 2  # this month, then last month
    assert not geo.asn_path().exists()


def test_data_flow_names_the_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(page_findings, "country", lambda ip: "US")
    monkeypatch.setattr(page_findings, "network", lambda ip: "Amazon.com, Inc.")
    requests = [{"host": "cdn.unknown-tool.io", "third_party": True}]
    (flow,) = page_findings.data_flow(requests, {"cdn.unknown-tool.io": "52.1.2.3"})
    assert flow["network"] == "Amazon.com, Inc." and flow["country"] == "US"
    (f,) = page_findings.outside_eu_finding("https://shop.example.com", [flow | {"in_eu": False}])
    assert f.evidence["companies"][0]["network"] == "Amazon.com, Inc."


def test_who_runs_an_address() -> None:
    cf = cdn_ranges.owner_of("104.16.1.1")
    assert cf is not None and (cf.kind, cf.name) == ("waf", "Cloudflare")
    assert cdn_ranges.owner_of("2606:4700::1").name == "Cloudflare"  # type: ignore[union-attr]
    aws = cdn_ranges.owner_of("52.95.110.1")
    assert aws is not None and aws.kind == "cloud"
    assert cdn_ranges.owner_of("203.0.113.10") is None  # an ordinary address: not in the lists
    assert cdn_ranges.owner_of("not an address") is None
    assert cdn_ranges.behind_cdn(["104.16.1.1", "104.16.2.2"]) == cf
    assert cdn_ranges.behind_cdn(["104.16.1.1", "203.0.113.10"]) is None
    assert cdn_ranges.behind_cdn([]) is None


def dns(**hosts: list[str]) -> DanglingResult:
    out = DanglingResult()
    for host, addresses in hosts.items():
        name = host.replace("_", ".")
        out.hosts[name] = HostCheck(name, [name], "ok", addresses=addresses)
    return out


def test_a_name_on_cloudflare_addresses_shows_as_behind_cloudflare() -> None:
    result = dns(shop_example_com=["104.16.1.1"], mail_example_com=["203.0.113.10"])
    rows = surface_names.build(["shop.example.com", "mail.example.com"], result, [], False)
    by = {r["host"]: r for r in rows}
    assert by["shop.example.com"]["platform"] == "Cloudflare"
    assert by["shop.example.com"]["platform_firewall"] == "Cloudflare"
    assert by["mail.example.com"]["platform"] == ""
    # A cloud's address names nothing: it may be one of your own servers.
    rows = surface_names.build(["api.example.com"], dns(api_example_com=["52.95.110.1"]), [], False)
    assert rows[0]["platform"] == ""


def test_a_name_that_shows_the_server_behind_the_cdn() -> None:
    names = [
        {"host": "shop.example.com", "addresses": ["104.16.1.1"]},
        {"host": "direct.example.com", "addresses": ["203.0.113.10"]},
        {"host": "blog.example.com", "addresses": ["5.6.7.8"]},  # not one of your servers
        {"host": "www.example.com", "addresses": ["104.16.2.2"]},  # behind the CDN as well
    ]
    yours = {"203.0.113.10": "web-1", "104.16.2.2": "odd"}
    (f,) = origin_findings(APP, names, yours)
    assert f.check_id == "surface.origin_exposed.direct.example.com"
    assert f.title == "direct.example.com shows the real address of the server behind Cloudflare"
    assert f.evidence == {
        "app_host": APP,
        "in_front": "Cloudflare",
        "host": "direct.example.com",
        "address": "203.0.113.10",
        "server": "web-1",
    }
    assert resolve(f.check_id).code == "SF-SEC-311"  # type: ignore[union-attr]
    # The app itself not behind a CDN: there is nothing to go around.
    names[0]["addresses"] = ["203.0.113.10"]
    assert origin_findings(APP, names, yours) == []
