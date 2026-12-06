"""Tests for the one-shot scan (python -m oneshot): the bad and good fake sites through the command
line (exit codes, the three formats, --output, --fail-on), a site that is down or behind a
firewall block reported as "Couldn't check" and never clean, private addresses refused, the DNS,
email and certificate checks with fake lookups, and the check list held to look-only kinds.

Uses: oneshot, worker.jobs (dns_hygiene, email_dns, tls), the fake test site. Used by: pytest.
"""

import io
import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import dns.exception
import pytest

from core.checks import CHECKS, attack_kinds
from core.config import get_settings
from oneshot import checks
from oneshot.checks import COULD_NOT, PARTLY, RAN, SKIPPED, SPECS, Target, scan
from oneshot.cli import ERROR, FOUND, OK, entry, main
from oneshot.report import OWN_SITES, as_data, as_text
from tests.site.server import FakeSite
from worker.jobs import dns_hygiene, email_dns, tls

DOMAIN = Target("https://fakeshop.test", "fakeshop.test")


def run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), out, err)
    return code, out.getvalue(), err.getvalue()


def by_kind(runs: list[checks.CheckRun]) -> dict[str, checks.CheckRun]:
    return {r.kind: r for r in runs}


def test_only_look_only_light_checks() -> None:
    kinds = {s.kind for s in SPECS}
    assert not kinds & attack_kinds()
    assert not any(CHECKS[k].heavy for k in kinds)
    assert not kinds & {"zap_baseline", "zap_full", "load_test", "kev_check", "api_test"}
    # Every other kind of the full product is named as not run.
    assert set(checks.not_run()) == set(CHECKS) - kinds


def test_bad_site_json(allow_local: None) -> None:
    with FakeSite("bad") as site:
        code, out, err = run(site.url, "--format", "json")
    assert code == FOUND
    data = json.loads(out)
    assert data["notice"] == OWN_SITES and data["site"] == site.url
    ids = {f["check_id"] for f in data["findings"]}
    assert {
        "headers.no_https",
        "headers.csp_missing",
        "exposed.env",
        "exposed.git_HEAD",
        "admin_panel.phpmyadmin",
        "admin_panel.tomcat_manager",
        "cors.wildcard_credentials",
    } <= ids
    # Worst first, each with its SF code and the written guide.
    assert data["findings"][0]["severity"] == "critical"
    csp = next(f for f in data["findings"] if f["check_id"] == "headers.csp_missing")
    assert csp["code"].startswith("SF-SEC-") and csp["check"] == "headers"
    assert csp["guide"]["why"] and csp["guide"]["steps"]
    status = {c["kind"]: c["status"] for c in data["checks"]}
    assert status["headers"] == status["exposed"] == status["admin_panels"] == status["cors"] == RAN
    # 127.0.0.1 is no domain: the DNS checks say so instead of passing.
    assert status["email_dns"] == status["dns_hygiene"] == status["tls"] == SKIPPED
    assert {"speed", "page_visit", "zap_full", "load_test"} <= {c["kind"] for c in data["not_run"]}
    assert "Checking: Security headers" in err


def test_bad_site_text_and_fail_on(allow_local: None) -> None:
    with FakeSite("bad") as site:
        code, out, _ = run(site.url, "--fail-on", "none")
    assert code == OK
    assert OWN_SITES in out
    assert "[Fix now] SF-" in out and "Why: " in out and "Steps:" in out
    assert "Skipped: the address is not a domain name" in out
    assert "Not run here (the full SecFlash has these)" in out
    assert "Speed (PageSpeed Insights and CrUX)" in out
    assert "Load test (Locust) (attack-style: only from the dashboard, with a warning)" in out
    assert "no Nuclei templates" in out


def test_good_site_and_markdown_file(allow_local: None, tmp_path: Path) -> None:
    target = tmp_path / "report.md"
    with FakeSite("good") as site:
        code, out, _ = run(site.url, "--format", "markdown", "--output", str(target))
        info_code, *_ = run(site.url, "--fail-on", "info")
    # http only: the good site still earns "not served over HTTPS" (fix now).
    assert code == FOUND and info_code == FOUND
    md = target.read_text(encoding="utf-8")
    assert md.startswith("# SecFlash one-shot scan\n") and "## Checks run" in md
    # Named for what it does here: the one-shot never runs Nuclei. The full product's label stays.
    assert "- Exposed files (own list): no issues" in md and "and Nuclei" not in md
    assert "- Exposed files (own list): no Nuclei templates" in md
    assert CHECKS["exposed"].label == "Exposed files (own list and Nuclei)"
    assert "- Admin panels open to the internet: no issues" in md
    assert "### 1. [Fix now] SF-" in md
    # The terminal still gets the text report.
    assert out.startswith("SecFlash one-shot scan\n") and f"Report written to {target}" in out


def test_site_down_is_not_clean(allow_local: None) -> None:
    with socket.socket() as s:  # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{s.getsockname()[1]}"
    code, out, err = run(url)
    assert code == ERROR and "not a clean result" in err
    assert "Security headers: Couldn't check: the site didn't answer (ConnectError)" in out
    assert "Admin panels open to the internet: Couldn't check: the site didn't answer" in out
    assert "no issues" not in out


def test_firewall_block_is_not_clean(allow_local: None) -> None:
    with FakeSite("good", vendor="vercel", block_after=0) as site:
        runs = by_kind(scan(checks.make_target(site.url)))
    assert runs["headers"].status == COULD_NOT
    assert runs["headers"].note.startswith("Vercel's firewall answered with a bot check")
    assert runs["exposed"].status == runs["cors"].status == COULD_NOT
    assert not any(r.findings for r in runs.values())


@pytest.mark.parametrize(
    "address",
    [
        "http://127.0.0.1:8080",
        "http://localhost",
        "http://10.0.0.5",
        "http://169.254.169.254",
        "ftp://example.com",
        "http://worker",
    ],
)
def test_private_and_local_addresses_refused(address: str) -> None:
    code, out, err = run(address)
    assert code == ERROR and out == "" and err.startswith(f"Can't scan {address}: ")


@pytest.mark.parametrize("production", ["0", "1"])  # the image sets SECFLASH_PRODUCTION=1
def test_dev_switch_stops_the_real_entry(monkeypatch: pytest.MonkeyPatch, production: str) -> None:
    monkeypatch.setenv("SECFLASH_PRODUCTION", production)
    monkeypatch.setenv("SECFLASH_DEV_ALLOW_LOCAL", "1")
    get_settings.cache_clear()
    err = io.StringIO()
    with FakeSite("bad") as site:
        assert entry([site.url], err) == ERROR
    assert "SECFLASH_DEV_ALLOW_LOCAL is set" in err.getvalue()


def test_real_entry_refuses_local_without_the_switch() -> None:
    err = io.StringIO()
    assert entry(["http://127.0.0.1:8080"], err) == ERROR
    assert err.getvalue().startswith("Can't scan http://127.0.0.1:8080: ")


def test_email_and_dns_checks(monkeypatch: pytest.MonkeyPatch, allow_local: None) -> None:
    table = {
        ("fakeshop.test", "MX"): ["mail.fakeshop.test"],
        ("fakeshop.test", "TXT"): ["v=spf1 +all"],
        ("_mta-sts.fakeshop.test", "TXT"): ["v=STSv1; id=1"],
        ("fakeshop.test", "CAA"): ['0 issue "letsencrypt.org"'],
    }

    def lookup(name: str, rtype: str) -> list[str] | None:
        if rtype == "DS":
            return None  # the lookup failed: DNSSEC couldn't be checked
        return table.get((name, rtype), [])

    real_fetch = dns_hygiene.fetch_policy
    with FakeSite("bad") as site:

        def fetch(url: str) -> tuple[int, str, str]:
            assert url == "https://mta-sts.fakeshop.test/.well-known/mta-sts.txt"
            return real_fetch(site.url + "/.well-known/mta-sts.txt")

        monkeypatch.setattr(email_dns, "dns_lookup", lambda n, t: table.get((n, t), []))
        monkeypatch.setattr(dns_hygiene, "dns_lookup", lookup)
        monkeypatch.setattr(dns_hygiene, "fetch_policy", fetch)
        runs = by_kind([checks._attempt(s, DOMAIN) for s in SPECS if "dns" in s.kind])
    mail = runs["email_dns"]
    assert mail.status == RAN
    assert {"email.spf_pass_all", "email.dmarc_missing"} <= {f.check_id for f in mail.findings}
    hygiene = runs["dns_hygiene"]
    assert hygiene.status == PARTLY and hygiene.unchecked == ["SF-EML-204 DNSSEC not turned on"]
    assert {"email.tlsrpt_missing", "email.mta_sts_policy_bad"} == {
        f.check_id for f in hygiene.findings
    }
    text = as_text(as_data(DOMAIN, list(runs.values()), datetime.now(UTC)))
    assert "2 issues. Couldn't check: SF-EML-204 DNSSEC not turned on" in text


def test_dns_timeout_is_could_not_check(monkeypatch: pytest.MonkeyPatch) -> None:
    def timeout(name: str, rtype: str) -> list[str]:
        raise dns.exception.Timeout

    monkeypatch.setattr(email_dns, "dns_lookup", timeout)
    run_ = checks._attempt(next(s for s in SPECS if s.kind == "email_dns"), DOMAIN)
    assert run_.status == COULD_NOT and run_.note == "a lookup failed (Timeout)"


def test_certificate_and_domain_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    soon = (datetime.now(UTC) + timedelta(days=3)).isoformat()
    cert: dict[str, Any] = {"ok": True, "not_after": soon, "issuer": "Fake CA"}
    domain: dict[str, Any] = {"ok": True, "domain": "fakeshop.test", "expires": soon}
    monkeypatch.setattr(tls, "fetch_certificate", lambda host, port: cert)
    monkeypatch.setattr(tls, "fetch_domain_expiry", lambda host, client: domain)
    spec = next(s for s in SPECS if s.kind == "tls")
    done = checks._attempt(spec, DOMAIN)
    assert done.status == RAN
    assert {f.check_id for f in done.findings} == {"tls.cert_expiring", "domain.expiring"}
    # No connection and no registry answer: both parts say so, nothing passes.
    cert.update(ok=None, error="could not connect")
    domain.update(ok=False)
    done = checks._attempt(spec, DOMAIN)
    assert done.status == PARTLY and done.findings == []
    assert done.unchecked == [
        "the certificate (no connection)",
        "the domain's expiry date (the registry gave none)",
    ]
    # A plain-http address on an IP has neither.
    assert checks._attempt(spec, Target("http://203.0.113.9", "203.0.113.9")).status == SKIPPED
