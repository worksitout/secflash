"""Tests for the DNS hygiene check with a fake DNS table: CAA found up the tree or missing, DNSSEC,
TLS-RPT only for a domain with mail, the MTA-STS policy file fetched from the fake test site
(testing mode and an unlisted MX on the bad site, a clean enforce policy on the good one), lookups
that fail keep their kinds unchecked, and a hosting platform's domain skips CAA and DNSSEC.

Uses: worker.jobs.dns_hygiene, core.targets, the fake test site. Used by: pytest.
"""

from collections.abc import Callable

import httpx
from sqlalchemy.orm import Session

from app.models import CheckResult
from core.codes import resolve
from core.targets import get_capped, guarded_client
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.dns_hygiene import analyse, mx_covered, on_platform, parse_policy
from worker.main import run_one

Table = dict[tuple[str, str], list[str] | None]


def fake(table: Table) -> Callable[[str, str], list[str] | None]:
    return lambda name, rtype: table.get((name, rtype), [])


def site_fetch(site: FakeSite) -> Callable[[str], tuple[int, str, str]]:
    """Fetch the policy from the fake site instead of https://mta-sts.<domain>, through the
    guard like the real fetch."""

    def fetch(url: str) -> tuple[int, str, str]:
        assert url == "https://mta-sts.fakeshop.test/.well-known/mta-sts.txt"
        with guarded_client(timeout=5, follow_redirects=False) as c:
            r, body = get_capped(c, site.url + "/.well-known/mta-sts.txt", 64_000)
        return r.status_code, r.headers.get("content-type", ""), body.decode()

    return fetch


def no_fetch(url: str) -> tuple[int, str, str]:
    raise AssertionError("no policy fetch expected")


MAIL: Table = {
    ("fakeshop.test", "MX"): ["mail.fakeshop.test"],
    ("_mta-sts.fakeshop.test", "TXT"): ["v=STSv1; id=1"],
}


def ids(out: list) -> set[str]:  # type: ignore[type-arg]
    return {f.check_id for f in out}


def test_codes() -> None:
    assert resolve("dns.caa_missing").code == "SF-EML-203"
    assert resolve("dns.dnssec_off").code == "SF-EML-204"
    assert resolve("email.tlsrpt_missing").code == "SF-EML-114"
    assert resolve("email.mta_sts_policy_bad").code == "SF-EML-112"
    assert resolve("email.mta_sts_testing").code == "SF-EML-113"


def test_bare_domain_without_anything() -> None:
    out, data, unchecked = analyse(
        "www.example.com", fake({("example.com", "MX"): ["mx.example.com"]}), no_fetch
    )
    assert ids(out) == {"dns.caa_missing", "dns.dnssec_off", "email.tlsrpt_missing"}
    caa = next(f for f in out if f.check_id == "dns.caa_missing")
    assert caa.location == "example.com"
    assert caa.evidence["names_checked"] == ["www.example.com", "example.com"]
    assert unchecked == [] and data["dnssec"] is False


def test_well_set_up_domain_and_caa_up_the_tree(allow_local: None) -> None:
    t: Table = {
        **MAIL,
        ("fakeshop.test", "CAA"): ['0 issue "letsencrypt.org"'],
        ("fakeshop.test", "DS"): ["2371 13 2 ABCDEF"],
        ("_smtp._tls.fakeshop.test", "TXT"): ["v=TLSRPTv1; rua=mailto:r@fakeshop.test"],
    }
    with FakeSite("good") as site:
        out, data, unchecked = analyse("www.fakeshop.test", fake(t), site_fetch(site))
    # www.fakeshop.test has no CAA of its own; the parent's counts (RFC 8659).
    assert out == [] and unchecked == []
    assert data["dnssec"] is True and data["mta_sts_mode"] == "enforce"


def test_bad_policy_from_the_fake_site(allow_local: None) -> None:
    with FakeSite("bad") as site:
        out, data, _ = analyse("fakeshop.test", fake(MAIL), site_fetch(site))
    by = {f.check_id: f for f in out}
    bad = by["email.mta_sts_policy_bad"]
    assert bad.severity == "medium"
    assert bad.evidence["problems"] == ["mail servers not listed in the policy: mail.fakeshop.test"]
    # A broken policy is reported as broken, not as "testing mode" too.
    assert "email.mta_sts_testing" not in by


def test_testing_mode_and_unreachable_policy() -> None:
    testing = "version: STSv1\nmode: testing\nmx: *.fakeshop.test\nmax_age: 86400\n"
    out, *_ = analyse("fakeshop.test", fake(MAIL), lambda u: (200, "text/plain", testing))
    assert "email.mta_sts_testing" in ids(out)

    def down(url: str) -> tuple[int, str, str]:
        raise httpx.ConnectError("refused")

    out, *_ = analyse("fakeshop.test", fake(MAIL), down)
    bad = next(f for f in out if f.check_id == "email.mta_sts_policy_bad")
    assert bad.evidence["problems"] == ["the policy file couldn't be fetched (ConnectError)"]
    out, *_ = analyse("fakeshop.test", fake(MAIL), lambda u: (200, "text/html", testing))
    bad = next(f for f in out if f.check_id == "email.mta_sts_policy_bad")
    assert bad.evidence["problems"] == ["served as text/html, not text/plain"]


def test_failed_lookups_are_unchecked_not_fine() -> None:
    t: Table = {
        ("example.com", "CAA"): None,
        ("example.com", "DS"): None,
        ("example.com", "MX"): None,
    }
    out, _, unchecked = analyse("example.com", fake(t), no_fetch)
    assert out == []
    assert set(unchecked) == {
        "dns.caa_missing",
        "dns.dnssec_off",
        "email.tlsrpt_missing",
        "email.mta_sts_policy_bad",
        "email.mta_sts_testing",
    }


def test_no_mail_no_tlsrpt_and_platform_domains() -> None:
    out, *_ = analyse("example.com", fake({}), no_fetch)
    assert "email.tlsrpt_missing" not in ids(out)
    out, data, _ = analyse("myshop.vercel.app", fake({}), no_fetch)
    assert out == [] and "zone" in data
    assert on_platform("me.github.io") and not on_platform("shop.co.uk")


def test_policy_parsing() -> None:
    p = parse_policy("version: STSv1\nmode: enforce\nmx: MX1.Example.com.\nmax_age: 600\n")
    assert p == {"version": "STSv1", "mode": "enforce", "mx": ["mx1.example.com"], "max_age": "600"}
    assert mx_covered("a.mail.example.com", ["*.mail.example.com"])
    assert not mx_covered("b.a.mail.example.com", ["*.mail.example.com"])
    assert not mx_covered("mail.example.com", ["*.mail.example.com"])


def test_an_ip_address_app_is_skipped_through_the_queue(db: Session, allow_local: None) -> None:
    with FakeSite("good") as site:
        c = client()
        setup_admin(c)
        app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
        r = c.post("/api/scans", json={"app_id": app_id, "kinds": ["dns_hygiene"]})
        assert r.status_code == 201, r.json()
        while run_one(db):
            pass
    row = db.query(CheckResult).filter_by(app_id=app_id, source="dns_hygiene").one()
    assert row.data["skipped"] == "not a domain name"
