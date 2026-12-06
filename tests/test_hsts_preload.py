"""Tests for the HSTS preload lookup in the headers check: the build-time reducer on a sample in
Chromium's format, which names a list entry covers, and when the finding is made. The headers of
the fake test site's good page are what the finding reads (HSTS without preload).

Uses: infra/hsts-preload/reduce.py, worker.jobs.security.hsts_preload,
worker.jobs.security.headers, tests.site. Used by: pytest.
"""

import importlib.util
from pathlib import Path

import pytest

from core.targets import guarded_client
from tests.site.server import FakeSite
from worker.jobs.security import headers, hsts_preload
from worker.jobs.security.headers import look_at

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = """// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license.
{
  "entries": [
    // gTLDs and eTLDs are welcome to preload if they are interested.
    { "name": "dev", "policy": "public-suffix", "mode": "force-https", "include_subdomains": true },
    { "name": "Example.COM", "policy": "custom", "mode": "force-https" },
    { "name": "shop.example.org", "policy": "bulk-1-year", "mode": "force-https",
      "include_subdomains": true },
    { "name": "pins-only.example", "policy": "custom" }
  ]
}
"""


def _reduce_module():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("reduce", ROOT / "infra/hsts-preload/reduce.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def preload(tmp_path: Path) -> Path:
    source, target = tmp_path / "in.json", tmp_path / "preload.txt"
    source.write_text(SAMPLE, encoding="utf-8")
    _reduce_module().main(str(source), str(target))
    return target


def test_reduce_keeps_names_only(preload: Path) -> None:
    assert preload.read_text(encoding="utf-8").splitlines() == [
        "dev\t1",
        "example.com\t0",
        "shop.example.org\t1",
    ]


def test_covering(preload: Path) -> None:
    assert hsts_preload.covering("secflash.dev", preload) == "dev"  # the whole .dev TLD
    assert hsts_preload.covering("example.com", preload) == "example.com"
    assert hsts_preload.covering("www.example.com", preload) is None  # no include_subdomains
    assert hsts_preload.covering("a.b.shop.example.org", preload) == "shop.example.org"
    assert hsts_preload.covering("example.org", preload) is None


def test_finding(preload: Path) -> None:
    hsts = "max-age=31536000; includeSubDomains"
    assert hsts_preload.finding("secflash.dev", hsts, preload) is None
    assert hsts_preload.finding("app.example.net", "", preload) is None  # SF-SEC-101's job
    assert hsts_preload.finding("10.0.0.5", hsts, preload) is None  # no name to list
    f = hsts_preload.finding("app.example.net", hsts, preload)
    assert f is not None and f.check_id == "headers.hsts_preload" and f.severity == "info"
    assert f.evidence["domain"] == "example.net" and not f.evidence["asks_preload"]
    assert "submit example.net at https://hstspreload.org/" in f.fix
    asks = hsts_preload.finding("example.net", hsts + "; preload", preload)
    assert asks is not None and asks.evidence["asks_preload"]
    assert "not on it yet" in asks.summary


def test_headers_check_reads_the_first_https_page(
    preload: Path, monkeypatch: pytest.MonkeyPatch, allow_local: None
) -> None:
    monkeypatch.setenv("SECFLASH_HSTS_PRELOAD", str(preload))
    with FakeSite("good") as site, guarded_client(timeout=5, only_hosts=["127.0.0.1"]) as c:
        page = look_at(c, site.url + "/").page
    # The fake site serves http on 127.0.0.1; as an https name it shows what the check reads.
    page = {**page, "final_url": "https://app.example.net/"}
    found = headers._preload("https://app.example.net", "app.example.net", [page])
    assert found is not None and [f.check_id for f in found] == ["headers.hsts_preload"]
    assert found[0].evidence["hsts"] == "max-age=31536000; includeSubDomains"
    assert headers._preload("http://app.example.net", "app.example.net", [page]) == []
    monkeypatch.setenv("SECFLASH_HSTS_PRELOAD", str(preload.parent / "missing.txt"))
    assert headers._preload("https://app.example.net", "app.example.net", [page]) is None
