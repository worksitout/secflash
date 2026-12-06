"""Tests for the wider outside port check: open ports past the risky list, new ones since the last
audit, a changed SSH host key, and ports open on IPv6 but not IPv4 (with "couldn't test" kept
apart from "fine"). Real sockets on the loopback address.

Uses: worker.jobs.server.ports, worker.jobs.server.outside, socket. Used by: pytest.
"""

import socket
from collections.abc import Iterator

import pytest

from core.findings import Severity
from worker.jobs.server import ports, sshaudit
from worker.jobs.server.outside import AuditResult


@pytest.fixture
def listening() -> Iterator[int]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        yield s.getsockname()[1]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _result(**data: object) -> AuditResult:
    return AuditResult(data={"host": "box.example", "address": "127.0.0.1", **data})


def test_common_ports_cover_the_low_range_and_known_services() -> None:
    assert len(ports.COMMON_PORTS) > 1000
    assert {22, 443, 1024, 2375, 5432, 6379, 8443, 27017} <= set(ports.COMMON_PORTS)
    assert len(set(ports.COMMON_PORTS)) == len(ports.COMMON_PORTS)


def test_scan_finds_only_open_ports(listening: int) -> None:
    closed = _free_port()
    assert ports.scan("127.0.0.1", [closed, listening]) == [listening]


def test_an_unexpected_open_port_is_good_to_know(listening: int) -> None:
    result = _result()
    ports.check_open_ports(result, "box.example", 22, previous={}, scan_ports=[listening])
    assert result.data["open_ports"] == [listening]
    f = result.findings[0]
    assert f.check_id == f"server.port_unexpected.{listening}"
    assert f.severity == Severity.info


def test_a_port_new_since_the_last_audit_is_fix_soon(listening: int) -> None:
    result = _result()
    previous = {"open_ports": [80]}
    ports.check_open_ports(result, "box.example", 22, previous=previous, scan_ports=[listening])
    assert result.data["new_ports"] == [listening]
    assert result.findings[0].severity == Severity.medium
    assert "since the last audit" in result.findings[0].title


def test_expected_and_risky_ports_add_no_second_finding(listening: int) -> None:
    result = _result(risky_open_ports=[listening])
    ports.check_open_ports(result, "box.example", 22, previous={}, scan_ports=[listening])
    assert result.findings == []
    result = _result()
    ports.check_open_ports(result, "box.example", listening, previous={}, scan_ports=[listening])
    assert result.findings == []


def test_no_address_means_the_outside_part_did_not_run() -> None:
    result = AuditResult(data={"host": "x"})
    ports.check_open_ports(result, "x", 22, previous={}, scan_ports=[1])
    assert "open_ports" not in result.data


def test_host_keys_come_from_ssh_audit_as_sha256_per_type() -> None:
    data = {
        "fingerprints": [
            {"hash": "abc", "hash_alg": "SHA256", "hostkey": "ssh-ed25519"},
            {"hash": "0c:5d", "hash_alg": "MD5", "hostkey": "ssh-ed25519"},
        ]
    }
    assert sshaudit.host_keys(data) == {"ssh-ed25519": "SHA256:abc"}
    assert sshaudit.host_keys({}) == {}


def test_a_changed_ssh_host_key_is_flagged() -> None:
    result = _result(ssh_host_keys={"ssh-ed25519": "SHA256:new"})
    previous = {"ssh_host_keys": {"ssh-ed25519": "SHA256:old"}}
    ports.check_host_key(result, "box.example", 22, previous)
    f = result.findings[0]
    assert f.check_id == "server.ssh_hostkey_changed" and f.severity == Severity.medium


def test_the_same_or_a_first_host_key_is_quiet() -> None:
    result = _result(ssh_host_keys={"ssh-ed25519": "SHA256:a"})
    ports.check_host_key(result, "box.example", 22, {"ssh_host_keys": {"ssh-ed25519": "SHA256:a"}})
    ports.check_host_key(result, "box.example", 22, {})
    assert result.findings == []


def test_ipv6_open_where_ipv4_is_closed_is_flagged(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ports, "resolve_checked", lambda h, p: ["2001:db8::1", "1.2.3.4"])
    monkeypatch.setattr(ports, "can_reach_ipv6", lambda addr: True)
    monkeypatch.setattr(ports, "scan", lambda addr, wanted, **kw: [8080, 443])
    result = _result(open_ports=[443])
    ports.check_ipv6(result, "box.example", 22, scan_ports=[443, 8080])
    assert result.data["ipv6"] == {"checked": True, "address": "2001:db8::1", "only_ipv6": [8080]}
    f = result.findings[0]
    assert f.check_id == "server.port_ipv6_only.8080" and f.severity == Severity.medium


def test_ipv6_is_skipped_with_a_reason_when_this_box_cant_reach_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ports, "resolve_checked", lambda h, p: ["2001:db8::1"])
    monkeypatch.setattr(ports, "can_reach_ipv6", lambda addr: False)
    result = _result(open_ports=[])
    ports.check_ipv6(result, "box.example", 22, scan_ports=[443])
    assert result.data["ipv6"]["checked"] is False
    assert "reach IPv6" in result.data["ipv6"]["reason"]
    assert result.findings == []


def test_a_host_without_ipv6_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ports, "resolve_checked", lambda h, p: ["1.2.3.4"])
    result = _result(open_ports=[])
    ports.check_ipv6(result, "box.example", 22, scan_ports=[443])
    assert result.data["ipv6"] == {"checked": False, "reason": "This server has no IPv6 address."}
