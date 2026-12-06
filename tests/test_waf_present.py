"""Tests for the waf_present check: wafw00f JSON -> one finding, bad output is an error, the
home page's headers name a platform firewall wafw00f misses (Vercel), and a full run against the
fake site posing as Vercel.

Uses: worker.jobs.waf_present, wafw00f, the fake test site. Used by: pytest.
"""

import json
import shutil

import httpx
import pytest
from sqlalchemy.orm import Session

from app.models import CheckResult, Finding
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.waf_present import from_headers, parse_wafw00f
from worker.main import run_one


def test_detected_waf_is_an_ok_finding() -> None:
    out = json.dumps(
        [
            {
                "url": "https://shop.example/",
                "detected": True,
                "firewall": "Cloudflare",
                "manufacturer": "Cloudflare Inc.",
                "trigger_url": "https://shop.example/?x=1",
            }
        ]
    )
    f = parse_wafw00f(out)
    assert len(f) == 1
    assert f[0].check_id == "waf.present"
    assert f[0].severity == "ok"
    assert "Cloudflare" in f[0].title
    assert f[0].location == "https://shop.example/"


def test_no_waf_is_a_medium_finding() -> None:
    out = json.dumps(
        [
            {
                "url": "https://shop.example/",
                "detected": False,
                "firewall": "None",
                "manufacturer": "None",
            }
        ]
    )
    f = parse_wafw00f(out)
    assert len(f) == 1
    assert f[0].check_id == "waf.none"
    assert f[0].severity == "medium"


def test_generic_detection_still_counts_as_present() -> None:
    out = json.dumps([{"url": "https://x/", "detected": True, "firewall": "Generic"}])
    f = parse_wafw00f(out)
    assert f[0].check_id == "waf.present"


def test_empty_or_bad_output_is_an_error_not_no_waf() -> None:
    # A crashed or silent tool proves nothing: it must not report (or close) "no WAF".
    for bad in ("", "not json", "[]", "[1]"):
        with pytest.raises(ValueError):
            parse_wafw00f(bad)


def test_platform_headers_show_a_firewall() -> None:
    vercel = httpx.Headers({"Server": "Vercel", "X-Vercel-Id": "fra1::iad1::x"})
    f = from_headers("https://shop.example/", 200, vercel, b"<html>")
    assert f is not None and f.check_id == "waf.present" and f.severity == "ok"
    assert f.title == "Web firewall in front: Vercel Firewall (Vercel)"
    # A firewall block from a named vendor proves a WAF too.
    cf = httpx.Headers({"cf-mitigated": "challenge"})
    g = from_headers("https://shop.example/", 403, cf, b"")
    assert g is not None and "Cloudflare" in g.title
    # A plain server, a plain 429 or a CDN alone prove nothing.
    for status, h in [
        (200, {"Server": "nginx/1.18.0"}),
        (429, {"Retry-After": "30"}),
        (200, {"x-served-by": "cache-fra-1-FRA"}),
    ]:
        assert from_headers("https://x/", status, httpx.Headers(h), b"") is None


@pytest.mark.skipif(shutil.which("wafw00f") is None, reason="wafw00f is not installed")
def test_a_vercel_site_is_not_reported_as_unprotected(db: Session, allow_local: None) -> None:
    # wafw00f knows Vercel only by its challenge page; the fake site sends Vercel's headers.
    with FakeSite("good", vendor="vercel") as site:
        c = client()
        setup_admin(c)
        app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
        c.post("/api/scans", json={"app_id": app_id, "kinds": ["waf_present"]})
        while run_one(db):
            pass
    # A present WAF is an "ok" result: kept on the check result, never an open issue.
    assert db.query(Finding).filter_by(app_id=app_id, check_id="waf.none").count() == 0
    result = db.query(CheckResult).filter_by(app_id=app_id, source="waf_present").one()
    assert result.data["detected"] is True, result.data
    assert result.data["title"] == "Web firewall in front: Vercel Firewall (Vercel)"
    assert result.data["evidence"]["seen_by"].startswith(("x-vercel-id", "server"))
