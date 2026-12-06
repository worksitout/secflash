"""Tests for SecFlash's own TLS look (tlsx): its answers turned into findings, the certificate
faults named on the TLS check's invalid-certificate finding, and that tlsx is handed only the
address the SSRF guard approved (a fake tlsx run; the real binary ran on the server, its answers
are the samples here).

Uses: worker.jobs.tls_local, worker.jobs.tls, core.codes, core.targets. Used by: pytest.
"""

import json
import subprocess
from datetime import UTC, datetime
from typing import Any

import pytest

from core.codes import resolve
from core.targets import TargetBlocked
from worker.jobs import tls, tls_local

# Trimmed from real tlsx 1.4.0 answers on 2026-11-27 (secflash.dev, tls-v1-0.badssl.com:1010,
# expired.badssl.com), run as tls_local.command builds it.
MODERN = {
    "host": "76.76.21.21", "ip": "76.76.21.21", "port": "443", "probe_status": True,
    "tls_version": "tls13", "mismatched": True, "subject_cn": "secflash.dev",
    "subject_an": ["secflash.dev"], "sni": "secflash.dev", "version_enum": ["tls13", "tls12"],
    "cipher_enum": [{"version": "tls13", "ciphers": {}}, {"version": "tls12", "ciphers": {}}],
}  # fmt: skip
OLD = {
    "host": "104.154.89.105", "ip": "104.154.89.105", "port": "1010", "probe_status": True,
    "tls_version": "tls10", "subject_cn": "*.badssl.com",
    "subject_an": ["*.badssl.com", "badssl.com"], "version_enum": ["tls10"],
    "cipher_enum": [{"version": "tls10", "ciphers": {"weak": ["AES128-SHA", "AES256-SHA"]}}],
}  # fmt: skip
EXPIRED = {**MODERN, "expired": True, "subject_an": ["*.badssl.com", "badssl.com"]}


def test_codes() -> None:
    assert resolve("tls.old_versions").code == "SF-SEC-207"
    assert resolve("tls.weak_ciphers").code == "SF-SEC-208"


def test_parse_takes_the_answered_probe() -> None:
    raw = "[INF] banner\n" + json.dumps({"probe_status": False}) + "\n" + json.dumps(MODERN)
    assert tls_local.parse(raw) == MODERN
    assert tls_local.parse("") is None


def test_modern_server_is_silent() -> None:
    assert tls_local.findings("secflash.dev", MODERN) == []
    assert tls_local.faults(MODERN, "secflash.dev") == []  # tlsx's own "mismatched" is ignored


def test_old_versions_and_weak_ciphers() -> None:
    out = {f.check_id: f for f in tls_local.findings("tls-v1-0.badssl.com", OLD)}
    old = out["tls.old_versions"]
    assert old.severity == "medium" and old.evidence["old"] == ["TLS 1.0"]
    assert old.title == "Old TLS versions switched on: TLS 1.0"
    weak = out["tls.weak_ciphers"]
    assert weak.severity == "info"  # weak, not insecure
    assert weak.evidence["weak"] == {"TLS 1.0": ["AES128-SHA", "AES256-SHA"]}
    insecure = {**OLD, "cipher_enum": [{"version": "tls12", "ciphers": {"insecure": ["RC4-SHA"]}}]}
    rc4 = {f.check_id: f for f in tls_local.findings("h.example", insecure)}["tls.weak_ciphers"]
    assert rc4.severity == "medium" and rc4.title == "Insecure ciphers allowed (1)"


def test_name_match_and_faults() -> None:
    assert tls_local.name_matches("expired.badssl.com", ["*.badssl.com"])
    assert not tls_local.name_matches("a.b.badssl.com", ["*.badssl.com"])  # one label only
    assert tls_local.faults(EXPIRED, "expired.badssl.com") == ["expired"]
    wrong = {**MODERN, "self_signed": True, "untrusted": True}
    assert tls_local.faults(wrong, "other.example") == ["self-signed", "issued for another name"]


def test_tls_check_names_the_fault() -> None:
    bad = tls.cert_findings(
        "https://expired.badssl.com", {"ok": False, "error": "certificate has expired"},
        datetime.now(UTC),
    )  # fmt: skip
    out = tls.with_faults(bad, EXPIRED, "expired.badssl.com")
    assert out[0].evidence["faults"] == ["expired"]
    assert out[0].summary.endswith("What is wrong: expired.")
    assert tls.with_faults(bad, None, "x")[0] is bad[0]


def _fake_run(seen: list[list[str]], record: dict[str, Any] | None = None) -> Any:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append(cmd)
        assert set(kwargs["env"]) == {"PATH", "HOME"}  # no ProjectDiscovery key can get in
        out = json.dumps(record or MODERN)
        return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

    return run


def test_look_uses_only_the_guarded_address(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(tls_local.shutil, "which", lambda name: "/usr/local/bin/tlsx")
    monkeypatch.setattr(tls_local, "resolve_checked", lambda h, p: ["2001:db8::1", "203.0.113.7"])
    monkeypatch.setattr(tls_local.subprocess, "run", _fake_run(seen, OLD))
    got = tls_local.look("app.example", 8443)
    cmd = seen[0]
    assert cmd[cmd.index("-u") + 1] == "203.0.113.7"  # IPv4 first, an IP and never the name
    assert cmd[cmd.index("-sni") + 1] == "app.example" and cmd[cmd.index("-p") + 1] == "8443"
    assert "-duc" in cmd and "-re" not in cmd and "-pd" not in cmd
    assert got.status == "ran: 2 found" and len(got.findings) == 2


def test_look_blocked_or_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(tls_local.subprocess, "run", _fake_run(seen))
    monkeypatch.setattr(tls_local.shutil, "which", lambda name: None)
    assert tls_local.look("app.example").status == "not installed"

    def blocked(host: str, port: int) -> list[str]:
        raise TargetBlocked("private address")

    monkeypatch.setattr(tls_local.shutil, "which", lambda name: "/usr/local/bin/tlsx")
    monkeypatch.setattr(tls_local, "resolve_checked", blocked)
    got = tls_local.look("app.example")
    assert got.record is None and got.status == "no address the guard allows" and seen == []


def _answers(seen: list[list[str]], *outs: dict[str, Any] | None) -> Any:
    """A fake tlsx giving each call its own answer (None: a reset, no record printed)."""

    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        out = outs[len(seen)]
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(out) if out else "", stderr="")

    return run


def test_certificate_and_versions_then_ciphers_in_two_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(tls_local.shutil, "which", lambda name: "/usr/local/bin/tlsx")
    monkeypatch.setattr(tls_local, "resolve_checked", lambda h, p: ["203.0.113.7"])
    old_expired = {**OLD, "expired": True, "cipher_enum": None}
    monkeypatch.setattr(tls_local.subprocess, "run", _answers(seen, old_expired, OLD))
    got = tls_local.look("tls-v1-0.badssl.com", 1010)
    first, second = seen
    assert "-version-enum" in first and "-ex" in first and "-cipher-enum" not in first
    assert "-cipher-enum" in second and "-ex" not in second
    assert got.unchecked == () and len(got.findings) == 2
    assert got.record and tls_local.faults(got.record, "tls-v1-0.badssl.com") == ["expired"]


def test_a_reset_in_the_cipher_listing_keeps_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(tls_local.shutil, "which", lambda name: "/usr/local/bin/tlsx")
    monkeypatch.setattr(tls_local, "resolve_checked", lambda h, p: ["203.0.113.7"])
    monkeypatch.setattr(tls_local.subprocess, "run", _answers(seen, {**OLD, "expired": True}, None))
    got = tls_local.look("tls-v1-0.badssl.com", 1010)
    assert [f.check_id for f in got.findings] == ["tls.old_versions"]
    assert got.unchecked == ("tls.weak_ciphers",)
    assert got.record and tls_local.faults(got.record, "tls-v1-0.badssl.com") == ["expired"]
    assert got.status == "ran: 1 found; no answer for the cipher listing (no TLS answer)"


def test_no_version_answer_still_names_the_certificate_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(tls_local.shutil, "which", lambda name: "/usr/local/bin/tlsx")
    monkeypatch.setattr(tls_local, "resolve_checked", lambda h, p: ["203.0.113.7"])
    monkeypatch.setattr(tls_local, "RETRY_PAUSE", 0)
    monkeypatch.setattr(tls_local.subprocess, "run", _answers(seen, None, None, EXPIRED))
    got = tls_local.look("expired.badssl.com")
    assert len(seen) == 3 and "-version-enum" in seen[1]  # the version call tried twice
    assert "-version-enum" not in seen[2]  # then one plain handshake, no listing
    assert got.findings == [] and got.unchecked == tls_local.CHECKS
    assert got.record and tls_local.faults(got.record, "expired.badssl.com") == ["expired"]
    seen.clear()
    monkeypatch.setattr(tls_local.subprocess, "run", _answers(seen, None, None, None))
    nothing = tls_local.look("expired.badssl.com")
    assert nothing.record is None and nothing.status == "no TLS answer"


def test_the_version_call_gets_a_second_try(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(tls_local.shutil, "which", lambda name: "/usr/local/bin/tlsx")
    monkeypatch.setattr(tls_local, "resolve_checked", lambda h, p: ["203.0.113.7"])
    monkeypatch.setattr(tls_local, "RETRY_PAUSE", 0)
    monkeypatch.setattr(tls_local.subprocess, "run", _answers(seen, None, OLD, OLD))
    got = tls_local.look("tls-v1-0.badssl.com", 1010)
    assert len(seen) == 3 and got.unchecked == () and len(got.findings) == 2
