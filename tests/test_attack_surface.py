"""Parse-only unit tests for the attack-surface check (no tools, no database): subfinder/httpx
output parsing and the non-production host flag.

Uses: worker.jobs (attack_surface, surface_certs). Used by: pytest.
"""

import json
import socket

import pytest

from core.findings import Severity
from worker.jobs.attack_surface import (
    _findings,
    _ip_findings,
    _nonprod_label,
    _root_domain,
    parse_httpx,
    parse_internetdb,
    parse_subfinder,
    probe_targets,
)
from worker.jobs.surface_certs import parse_certs


def test_parse_internetdb_keeps_ports_and_vulns() -> None:
    body = json.dumps({"ports": [443, 22, 3306], "vulns": ["CVE-1", "CVE-2"], "cpes": ["x"]})
    out = parse_internetdb(body)
    assert out["ports"] == [22, 443, 3306]  # sorted
    assert out["vulns"] == ["CVE-1", "CVE-2"]
    assert parse_internetdb("junk") == {}


def test_ip_findings_flag_sensitive_ports_and_cves() -> None:
    data = {"ports": [443, 3306], "vulns": ["CVE-2026-1"]}
    out = _ip_findings("203.0.113.5", "db.shop.example", data)
    ids = {f.check_id for f in out}
    assert "surface.ports.203.0.113.5" in ids
    assert "surface.cve.203.0.113.5" in ids
    ports = next(f for f in out if f.check_id.startswith("surface.ports"))
    assert ports.severity == Severity.medium  # 3306 (MySQL) is sensitive


def test_ip_findings_name_ai_tools_on_their_own_ports() -> None:
    data = {"ports": [443, 6333, 7860, 8888, 11434]}
    (ports,) = _ip_findings("203.0.113.7", "ai.shop.example", data)
    assert ports.severity == Severity.medium
    assert ports.evidence["sensitive"] == {
        6333: "Qdrant",
        7860: "Gradio",
        8888: "Jupyter",
        11434: "Ollama",
    }
    # Chroma's 8000 is everyone's dev port: open is worth a line, but it isn't named.
    (plain,) = _ip_findings("203.0.113.8", "dev.shop.example", {"ports": [443, 8000]})
    assert plain.severity == Severity.info and "8000" in plain.title


def test_ip_findings_quiet_for_plain_web() -> None:
    # Only 80/443 open and no CVEs → nothing to report.
    assert _ip_findings("203.0.113.6", "shop.example", {"ports": [80, 443], "vulns": []}) == []


def test_parse_certs_keeps_in_domain_dedupes_strips_wildcards() -> None:
    body = json.dumps(
        [
            {"name_value": "api.shop.example\n*.shop.example", "common_name": "shop.example"},
            {"name_value": "staging.shop.example", "common_name": "api.shop.example"},
            {"name_value": "other.example", "common_name": "*.other.example"},
        ]
    )
    hosts = [s.host for s in parse_certs(body, "shop.example") or []]
    assert "api.shop.example" in hosts
    assert "staging.shop.example" in hosts
    assert "shop.example" in hosts
    assert "other.example" not in hosts  # outside the domain
    assert all(not h.startswith("*.") for h in hosts)  # wildcards stripped
    assert len(hosts) == len(set(hosts))  # deduped


def test_parse_certs_bad_json_is_none() -> None:
    assert parse_certs("not json", "shop.example") is None
    assert parse_certs("", "shop.example") is None
    assert parse_certs("[]", "shop.example") == []


def test_root_domain() -> None:
    assert _root_domain("www.shop.example") == "shop.example"
    assert _root_domain("shop.example") == "shop.example"
    assert _root_domain("a.b.shop.example") == "shop.example"
    # Shared suffixes keep the owner's own label: never widen to other people's sites.
    assert _root_domain("me.github.io") == "me.github.io"
    assert _root_domain("www.shop.co.uk") == "shop.co.uk"
    assert _root_domain("api.shop.co.uk") == "shop.co.uk"


def test_probe_targets_drop_hosts_the_guard_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    # A certificate-log subdomain pointing at a private or metadata address is never probed.
    addrs = {"api.shop.example": "93.184.216.34", "db.shop.example": "10.0.0.5",
             "meta.shop.example": "169.254.169.254"}  # fmt: skip

    def fake_getaddrinfo(host: str, port: int, **_: object) -> list[tuple[object, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (addrs[host], port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert probe_targets(sorted(addrs), []) == ["api.shop.example"]


def test_parse_subfinder_dedupes_and_lowercases() -> None:
    text = "api.shop.example\nStaging.shop.example\napi.shop.example\n\n  \n"
    assert parse_subfinder(text) == ["api.shop.example", "staging.shop.example"]


def test_parse_httpx_reads_jsonl_and_skips_junk() -> None:
    jsonl = (
        '{"input":"api.shop.example","url":"https://api.shop.example","status_code":200,'
        '"webserver":"nginx"}\n'
        '{"host":"staging.shop.example","url":"http://staging.shop.example","status_code":403}\n'
        "not-json\n"
    )
    rows = parse_httpx(jsonl)
    assert len(rows) == 2
    assert rows[0]["host"] == "api.shop.example" and rows[0]["status"] == 200
    assert rows[1]["host"] == "staging.shop.example"


def test_nonprod_label() -> None:
    assert _nonprod_label("staging.shop.example") == "staging"
    assert _nonprod_label("dev-api.shop.example") == "dev"
    assert _nonprod_label("api.shop.example") is None  # production-looking, not flagged
    assert _nonprod_label("developers.shop.example") is None  # not "dev" / "dev-"


def test_findings_flag_nonprod_hosts() -> None:
    live = [
        {
            "host": "api.shop.example",
            "url": "https://api.shop.example",
            "status": 200,
            "webserver": "nginx",
        },
        {
            "host": "staging.shop.example",
            "url": "http://staging.shop.example",
            "status": 200,
            "webserver": None,
        },
    ]
    findings = _findings("shop.example", ["api.shop.example", "staging.shop.example"], live)
    ids = [f.check_id for f in findings]
    assert "surface.subdomains" in ids
    nonprod = [f for f in findings if f.check_id == "surface.nonprod"]
    assert len(nonprod) == 1
    assert nonprod[0].location == "staging.shop.example"
    assert nonprod[0].severity == Severity.medium


def test_findings_flag_nonprod_seen_but_not_live() -> None:
    # Discovered in crt.sh (no liveness run): a dev host should be flagged info, not medium.
    findings = _findings("shop.example", ["dev.shop.example", "api.shop.example"], [])
    seen = [f for f in findings if f.check_id == "surface.nonprod_seen"]
    assert len(seen) == 1
    assert seen[0].location == "dev.shop.example"
    assert seen[0].severity == Severity.info
    assert not [f for f in findings if f.check_id == "surface.nonprod"]  # none live
