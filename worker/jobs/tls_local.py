"""SecFlash's own TLS look, part of the TLS check: tlsx (ProjectDiscovery, MIT, a separate
program) connects from the box and lists the TLS versions and the weak or insecure ciphers the
server accepts. Two findings: old versions on (SF-SEC-207) and weak ciphers (SF-SEC-208). For an
invalid certificate it also names the fault (expired, self-signed, untrusted, wrong name), which
the TLS check adds to its own finding. SSL Labs' grade stays as it was; this needs no outside
service.

tlsx connects only to the address the SSRF guard checked (core.targets.resolve_checked), given as
an IP with the host name as SNI, so it never looks the name up itself. It runs with a bare
environment (no ProjectDiscovery key, no update check, no revocation download), one target at a
time, in Go's own TLS mode (ctls: tlsx's ztls mode took over two minutes on a test host), five
cipher handshakes at once, and 120 seconds in all. Two tlsx calls: the certificate and the TLS
versions first (a handful of handshakes, tried twice; when even that gets no answer, one plain
handshake for the certificate alone), then the cipher listing, one handshake per weak or insecure
cipher Go knows, per TLS version. A host firewall may start refusing during the listing: that
loses only the cipher answer (its old issue stays open), never the certificate fault or the
versions.
tlsx's own "mismatched" flag compares the certificate with the IP it was given, so the name
check is done here from the certificate's names. A missing tool or a failed run checks nothing,
and the old issues stay open.
Uses: subprocess (tlsx), core.targets, core.findings. Used by: worker.jobs.tls.
"""

import ipaddress
import json
import os
import shutil
import subprocess  # noqa: S404 (fixed binary and arguments, no shell)
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any

from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, resolve_checked

TOOL = "tlsx"
TIMEOUT = 120  # all calls together
CHECKS = ("tls.old_versions", "tls.weak_ciphers")
CERT, VERSIONS, CIPHERS = "cert", "versions", "ciphers"  # what one tlsx call asks
RETRY_PAUSE = 3  # seconds before the second try of the version call
OLD = {"ssl30": "SSL 3.0", "tls10": "TLS 1.0", "tls11": "TLS 1.1"}
NAMES = {**OLD, "tls12": "TLS 1.2", "tls13": "TLS 1.3"}
MAX_CIPHERS = 30  # cipher names kept in the evidence


@dataclass
class TlsLook:
    record: dict[str, Any] | None = None  # tlsx's answer; None when it didn't run or failed
    status: str = ""  # what happened, kept in the check's result
    findings: list[FindingIn] = field(default_factory=list)
    unchecked: tuple[str, ...] = CHECKS  # checks with no answer: their old issues stay open


def command(exe: str, addr: str, port: int, host: str, ask: str = VERSIONS) -> list[str]:
    """One tlsx call: CERT (one handshake), VERSIONS (the certificate and each TLS version) or
    CIPHERS (the weak and insecure ciphers of each version)."""
    ip_version = "6" if ipaddress.ip_address(addr).version == 6 else "4"
    what = {
        CERT: ["-tls-version", "-cipher", "-ex", "-ss", "-un"],
        VERSIONS: ["-tls-version", "-cipher", "-version-enum", "-ex", "-ss", "-un"],
        CIPHERS: ["-version-enum", "-cipher-enum", "-cipher-type", "weak,insecure"],
    }[ask]
    return [
        exe, "-u", addr, "-p", str(port), "-sni", host, "-iv", ip_version,
        "-json", "-silent", "-nc", "-duc", *what, "-sm", "ctls",
        "-timeout", "3", "-retry", "1", "-c", "1", "-cec", "5",
    ]  # fmt: skip


def parse(raw: str) -> dict[str, Any] | None:
    """The answer for the target: the JSON line whose probe went through."""
    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        record = json.loads(line)
        if isinstance(record, dict) and record.get("probe_status"):
            return record
    return None


def name_matches(host: str, names: list[str]) -> bool:
    """The host is one of the certificate's names, or under one of its wildcards (one label)."""
    host = host.lower().rstrip(".")
    for name in (n.lower().rstrip(".") for n in names):
        if name == host:
            return True
        if (
            name.startswith("*.")
            and host.count(".") == name.count(".")
            and (host.split(".", 1)[1] == name[2:])
        ):
            return True
    return False


def faults(record: dict[str, Any], host: str) -> list[str]:
    """What is wrong with the certificate, in plain words."""
    out = []
    if record.get("expired"):
        out.append("expired")
    if record.get("self_signed"):
        out.append("self-signed")
    elif record.get("untrusted"):
        out.append("not signed by a trusted authority")
    names = list(record.get("subject_an") or []) or [str(record.get("subject_cn") or "")]
    if not name_matches(host, [n for n in names if n]):
        out.append("issued for another name")
    return out


def _ciphers(record: dict[str, Any], kind: str) -> dict[str, list[str]]:
    """The ciphers of one kind (weak, insecure) tlsx found, by TLS version."""
    out: dict[str, list[str]] = {}
    for row in record.get("cipher_enum") or []:
        found = sorted(set((row.get("ciphers") or {}).get(kind) or []))
        if found:
            out[NAMES.get(str(row.get("version")), str(row.get("version")))] = found
    return out


def findings(host: str, record: dict[str, Any]) -> list[FindingIn]:
    out: list[FindingIn] = []
    offered = [str(v) for v in record.get("version_enum") or []]
    old = [OLD[v] for v in OLD if v in offered]
    if old:
        out.append(
            FindingIn(
                check_id="tls.old_versions",
                category=Category.security,
                severity=Severity.medium,
                title=f"Old TLS versions switched on: {', '.join(old)}",
                location=host,
                summary=f"The server still accepts {' and '.join(old)}. Browsers dropped these "
                "years ago because of known breaks, so they only help an attacker.",
                evidence={
                    "tool": TOOL,
                    "offered": [NAMES.get(v, v) for v in offered],
                    "old": old,
                    "address": record.get("ip", ""),
                },
                fix="Allow only TLS 1.2 and 1.3 in the web server, load balancer or CDN.",
            )
        )
    insecure, weak = _ciphers(record, "insecure"), _ciphers(record, "weak")
    if insecure or weak:
        names = sorted({c for found in (*insecure.values(), *weak.values()) for c in found})
        out.append(
            FindingIn(
                check_id="tls.weak_ciphers",
                category=Category.security,
                severity=Severity.medium if insecure else Severity.info,
                title=f"{'Insecure' if insecure else 'Weak'} ciphers allowed ({len(names)})",
                location=host,
                summary=(
                    "The server accepts ciphers with known breaks, so recorded traffic may be "
                    "read later."
                    if insecure
                    else "The server accepts older ciphers that are rated weak. They are not "
                    "broken today, but stronger ones are available to every current browser."
                ),
                evidence={
                    "tool": TOOL,
                    "insecure": {v: c[:MAX_CIPHERS] for v, c in insecure.items()},
                    "weak": {v: c[:MAX_CIPHERS] for v, c in weak.items()},
                    "address": record.get("ip", ""),
                },
                fix="Use the 'intermediate' cipher list from Mozilla's SSL Configuration "
                "Generator for your server, and turn off TLS 1.0 and 1.1.",
            )
        )
    return out


def _address(host: str, port: int) -> str | None:
    """The first address the SSRF guard approved, IPv4 first."""
    try:
        addrs = list(resolve_checked(host, port))
    except TargetBlocked:
        return None
    addrs.sort(key=lambda a: ipaddress.ip_address(a).version)
    return addrs[0] if addrs else None


def _run(cmd: list[str], home: str, timeout: float) -> tuple[dict[str, Any] | None, str]:
    """One tlsx call: (its answer, "" or why there is none)."""
    if timeout < 5:
        return None, "out of time"
    try:
        proc = subprocess.run(  # noqa: S603
            cmd,
            cwd=home,
            env={"PATH": os.environ.get("PATH", ""), "HOME": home},
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"failed: over {round(timeout)} seconds"
    if proc.returncode != 0:
        return None, f"failed: exit {proc.returncode}: {proc.stderr.strip()[-200:]}"
    try:
        record = parse(proc.stdout)
    except ValueError as exc:
        return None, f"unreadable output: {str(exc)[:200]}"
    return record, "" if record is not None else "no TLS answer"


def look(host: str, port: int = 443) -> TlsLook:
    exe = shutil.which(TOOL)
    if exe is None:
        return TlsLook(status="not installed")
    addr = _address(host, port)
    if addr is None:
        return TlsLook(status="no address the guard allows")
    start = time.monotonic()

    def left(share: float) -> float:
        return min(TIMEOUT * share, TIMEOUT - (time.monotonic() - start))

    with tempfile.TemporaryDirectory(prefix="secflash-tlsx-") as home:
        record, why = _run(command(exe, addr, port, host, VERSIONS), home, left(0.3))
        if record is None:
            # tlsx prints nothing when one version handshake is reset: one more try.
            time.sleep(RETRY_PAUSE)
            record, why = _run(command(exe, addr, port, host, VERSIONS), home, left(0.3))
        versions = record is not None
        if record is None:
            # Even the version handshakes got no answer: one plain handshake keeps the
            # certificate's faults.
            record, _ = _run(command(exe, addr, port, host, CERT), home, left(0.2))
            if record is None:
                return TlsLook(status=why)
        listing, cipher_why = None, "not asked"
        if versions:
            listing, cipher_why = _run(command(exe, addr, port, host, CIPHERS), home, left(1))
    unchecked: list[str] = []
    if not versions:
        record.pop("version_enum", None)
        unchecked.append("tls.old_versions")
    if listing is None:
        record.pop("cipher_enum", None)
        unchecked.append("tls.weak_ciphers")
    else:
        record["cipher_enum"] = listing.get("cipher_enum") or []
    found = [f for f in findings(host, record) if f.check_id not in unchecked]
    status = f"ran: {len(found)} found"
    if unchecked:
        status += "; no answer for " + (
            "the TLS versions or ciphers" if not versions else f"the cipher listing ({cipher_why})"
        )
    return TlsLook(record, status, found, tuple(unchecked))
