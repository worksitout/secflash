"""Tests for the hosted version's replacement of Shodan's InternetDB in the attack surface check:
in cloud mode InternetDB is never asked, and SecFlash looks at the app's own address itself
(worker.jobs.surface_ports: a short port list, IPv4, only an address the SSRF guard let through),
the report says known holes aren't checked, and a self-hosted install behaves as before. Also the
guard's additions for the hosted version: BLOCKED_NETWORKS and 6to4 addresses.

Uses: worker.jobs (attack_surface, surface_ports), core (cloud_mode, targets, config).
Used by: pytest.
"""

import ipaddress
import socket
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.services.domain_names import Seen
from core import cloud_mode
from core.config import Settings, get_settings
from core.findings import FindingIn, Severity
from core.targets import TargetBlocked, check_ip, check_url
from worker.jobs import attack_surface, surface_ports
from worker.jobs.dangling_dns import DanglingResult
from worker.jobs.takeover import TakeoverResult

PUBLIC = "93.184.216.34"


def _resolves_to(monkeypatch: pytest.MonkeyPatch, *addrs: str) -> None:
    def fake(host: str, port: int, **_: Any) -> list[Any]:
        return [
            (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 0, "", (a, port))
            for a in addrs
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake)


@pytest.fixture
def saved(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Run the check with every outside call stubbed; what it would save lands here."""
    out: dict[str, Any] = {}

    def save(_ctx: Any, source: str, findings: list[FindingIn], meta: dict[str, Any], **_: Any):
        out.update(source=source, findings=findings, meta=meta)

    monkeypatch.setattr(attack_surface, "save", save)
    monkeypatch.setattr(
        attack_surface,
        "fetch_certs",
        lambda _d: [Seen(h, "certificate") for h in ["staging.shop.example"]],
    )
    # No database here: the name list and your servers' addresses are left out.
    monkeypatch.setattr(attack_surface, "note_names", lambda *_a, **_k: [])
    monkeypatch.setattr(attack_surface, "your_addresses", lambda _db: {})
    monkeypatch.setattr(attack_surface.shutil, "which", lambda _n: None)
    monkeypatch.setattr(attack_surface, "check_hosts", lambda _h: DanglingResult())
    monkeypatch.setattr(
        attack_surface, "check_takeover", lambda *_a, **_k: TakeoverResult("no host to reach")
    )
    _resolves_to(monkeypatch, PUBLIC)
    return out


def _run() -> None:
    app = SimpleNamespace(url="https://shop.example", host="shop.example", allowed_ports=[])
    attack_surface.run_attack_surface(SimpleNamespace(app=app, db=None))  # type: ignore[arg-type]


def test_cloud_mode_never_asks_internetdb(
    saved: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(*_a: Any, **_k: Any) -> None:
        raise AssertionError("InternetDB was asked in cloud mode")

    monkeypatch.setattr(cloud_mode, "enabled", lambda: True)
    monkeypatch.setattr(attack_surface, "fetch_internetdb", never)
    monkeypatch.setattr(attack_surface.httpx, "get", never)
    tried: list[tuple[str, list[int]]] = []

    def scan(addr: str, ports: Any, **_: Any) -> list[int]:
        tried.append((addr, list(ports)))
        return [22, 6379]

    monkeypatch.setattr(surface_ports, "scan", scan)
    _run()
    # One look, at the app's own address, on the short list: never the subdomain crt.sh named.
    assert tried == [(PUBLIC, sorted(set(attack_surface.OWN_LOOK_PORTS)))]
    assert len(tried[0][1]) <= surface_ports.MAX_PORTS
    assert saved["meta"]["ports_seen_by"] == "secflash"
    assert saved["meta"]["known_holes_checked"] is False and saved["meta"]["ips"] == 1
    ports = next(f for f in saved["findings"] if f.check_id == f"surface.ports.{PUBLIC}")
    assert ports.severity == Severity.medium and "6379 (Redis)" in ports.title
    assert ports.summary.startswith("SecFlash saw these ports open.")
    assert not [f for f in saved["findings"] if f.check_id.startswith("surface.cve.")]
    subdomains = next(f for f in saved["findings"] if f.check_id == "surface.subdomains")
    assert subdomains.summary.endswith(attack_surface.HOLES_NOT_CHECKED)


def test_self_hosted_asks_internetdb_as_before(
    saved: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []

    def internetdb(ip: str) -> dict[str, Any]:
        asked.append(ip)
        return {"ports": [80, 443, 3306], "vulns": ["CVE-2024-0001"]}

    def never(*_a: Any, **_k: Any) -> None:
        raise AssertionError("a self-hosted install made its own port look")

    monkeypatch.setattr(attack_surface, "fetch_internetdb", internetdb)
    monkeypatch.setattr(attack_surface, "_resolve_global", lambda _h: PUBLIC)
    monkeypatch.setattr(surface_ports, "scan", never)
    _run()
    assert asked == [PUBLIC]
    assert saved["meta"]["ports_seen_by"] == "shodan" and saved["meta"]["known_holes_checked"]
    ports = next(f for f in saved["findings"] if f.check_id == f"surface.ports.{PUBLIC}")
    assert ports.summary.startswith("Shodan saw these ports open.")
    assert [f for f in saved["findings"] if f.check_id == f"surface.cve.{PUBLIC}"]
    subdomains = next(f for f in saved["findings"] if f.check_id == "surface.subdomains")
    assert subdomains.summary == "Subdomains found in certificate-transparency logs."


def test_own_look_only_touches_addresses_the_guard_lets_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def never(*_a: Any, **_k: Any) -> None:
        raise AssertionError("a refused address was connected to")

    monkeypatch.setattr(surface_ports, "scan", never)
    for inside in ("10.0.0.5", "169.254.169.254", "127.0.0.1", "100.64.0.1"):
        _resolves_to(monkeypatch, inside)
        assert surface_ports.look("shop.example", [22]) == []
    # One private address among public ones refuses the whole host (DNS can't smuggle it in).
    _resolves_to(monkeypatch, PUBLIC, "10.0.0.5")
    assert surface_ports.look("shop.example", [22]) == []
    assert surface_ports.look("postgres", [5432]) == []  # a compose service name


def test_own_look_is_capped_and_ipv4_only(monkeypatch: pytest.MonkeyPatch) -> None:
    tried: list[tuple[str, int]] = []

    def scan(addr: str, ports: Any, **_: Any) -> list[int]:
        tried.append((addr, len(list(ports))))
        return []

    monkeypatch.setattr(surface_ports, "scan", scan)
    _resolves_to(monkeypatch, "2606:2800:220:1::1", PUBLIC, "93.184.216.35", "93.184.216.36")
    out = surface_ports.look("shop.example", range(1, 2000))
    assert [addr for addr, _ in out] == [PUBLIC, "93.184.216.35"]
    assert tried == [(PUBLIC, surface_ports.MAX_PORTS), ("93.184.216.35", surface_ports.MAX_PORTS)]
    assert all(data == {"ports": [], "vulns": []} for _, data in out)


@pytest.fixture
def fleet(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("BLOCKED_NETWORKS", "203.0.114.0/24, 198.51.99.7,2a01:4f8:aaaa::/48")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_blocked_networks_refuse_public_addresses(fleet: None) -> None:
    for ours in ("203.0.114.9", "198.51.99.7", "2a01:4f8:aaaa::1", "::ffff:203.0.114.9"):
        with pytest.raises(TargetBlocked, match="is not allowed"):
            check_ip(ipaddress.ip_address(ours))
    with pytest.raises(TargetBlocked):
        check_url("https://203.0.114.9/")
    check_ip(ipaddress.ip_address("198.51.99.8"))  # the neighbour is anyone's
    check_ip(ipaddress.ip_address(PUBLIC))


def test_no_blocked_networks_by_default() -> None:
    assert get_settings().blocked_networks == ""
    check_ip(ipaddress.ip_address("203.0.114.9"))


def test_a_blocked_network_nobody_can_read_stops_the_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BLOCKED_NETWORKS", "10.0.0.0/8, not-a-network")
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize("ip", ["2002:7f00:1::", "2002:a9fe:a9fe::1", "2002:0a00:0001::1"])
def test_6to4_addresses_are_refused(ip: str) -> None:
    # They carry an IPv4 address inside: loopback, the metadata address, a private one.
    with pytest.raises(TargetBlocked):
        check_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize(
    "ip",
    [
        "169.254.169.254",  # cloud metadata (Hetzner, AWS, GCP, Azure, DigitalOcean)
        "172.31.1.1",  # Hetzner's gateway
        "10.0.0.2",  # a provider's private network
        "100.64.0.1",  # carrier-grade NAT, used inside some clouds
        "192.0.0.8",
        "198.18.0.1",
        "fe80::1",
        "fd00::1",
        "fd00:ec2::254",  # AWS's IPv6 metadata address
    ],
)
def test_a_cloud_providers_internal_ranges_are_refused(ip: str) -> None:
    with pytest.raises(TargetBlocked):
        check_ip(ipaddress.ip_address(ip))
