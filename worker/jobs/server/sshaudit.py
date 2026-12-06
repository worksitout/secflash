"""ssh-audit (MIT, pinned in uv.lock with its hash) in the outside-in server audit: which key
exchanges, host keys, ciphers and MACs the SSH server offers, and which of those ssh-audit fails.

It connects to the address the SSRF guard already resolved (never the name again), with its
connection-rate test switched off, so it's one short look like `ssh -v`, not an attack.
- Broken algorithms (MD5, 3DES, RC4, SHA-1 key exchange, DSA, 1024-bit groups, small RSA keys)
  give a "fix soon" finding per kind, with the sshd_config line that removes them.
- Algorithms ssh-audit fails for weaker reasons (NIST curves, hmac-sha1) give a "good to know" one.
- CVEs ssh-audit matches by version are "good to know": distributions patch without bumping it.
Uses: subprocess, core.findings. Used by: worker.jobs.server.outside, worker.jobs.server.verify.
"""

import json
import re
import shutil
import subprocess  # noqa: S404 (fixed binary, no shell)
import sys
from typing import Any

from core.findings import Category, FindingIn, Severity

TIMEOUT = 40
# kind in ssh-audit's JSON -> (name in findings, sshd_config directive)
KINDS = {
    "kex": ("key exchange", "KexAlgorithms"),
    "key": ("host key", "HostKeyAlgorithms"),
    "enc": ("cipher", "Ciphers"),
    "mac": ("MAC", "MACs"),
}
CHECK_IDS = {"kex": "kex", "key": "hostkey", "enc": "cipher", "mac": "mac"}
BROKEN = re.compile(
    r"md5|3des|des-cbc|arcfour|rc4|blowfish|cast128|ssh-dss|(?<!ec)dsa|"
    r"diffie-hellman-group1-|diffie-hellman-group14-sha1|group-exchange-sha1|^none$|umac-32",
    re.I,
)
MIN_RSA = 2048


class SshAuditError(RuntimeError):
    pass


def command(addr: str, port: int) -> list[str]:
    exe = shutil.which("ssh-audit")
    base = [exe] if exe else [sys.executable, "-m", "ssh_audit.ssh_audit"]
    return [*base, "-j", "--skip-rate-test", "-t", "15", "-p", str(port), addr]


def run_ssh_audit(addr: str, port: int) -> dict[str, Any]:
    """addr must already be checked by core.targets (resolve_checked). Exit codes 0-3 are
    findings levels; anything without JSON is an error."""
    try:
        r = subprocess.run(  # noqa: S603 (fixed binary and arguments, addr is SSRF-checked)
            command(addr, port),
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SshAuditError(f"ssh-audit didn't run: {type(exc).__name__}") from exc
    try:
        data = json.loads(r.stdout)
    except ValueError as exc:
        why = (r.stdout or r.stderr).strip().splitlines()[-1:] or [f"exit {r.returncode}"]
        raise SshAuditError(f"ssh-audit gave no result: {why[0][:200]}") from exc
    if not isinstance(data, dict):
        raise SshAuditError("ssh-audit gave no result")
    return data


def host_keys(data: dict[str, Any]) -> dict[str, str]:
    """The server's SSH host keys, type -> SHA256 fingerprint, to notice one changing."""
    return {
        str(f.get("hostkey")): f"SHA256:{f.get('hash')}"
        for f in data.get("fingerprints") or []
        if f.get("hash_alg") == "SHA256"
    }


def weak_algorithms(data: dict[str, Any]) -> dict[str, dict[str, list[str]]]:
    """{kind: {"broken": [...], "weak": [...]}} for each kind with something ssh-audit fails."""
    out: dict[str, dict[str, list[str]]] = {}
    for kind in KINDS:
        broken: list[str] = []
        weak: list[str] = []
        for item in data.get(kind) or []:
            name = str(item.get("algorithm", ""))[:80]
            fails = (item.get("notes") or {}).get("fail") or []
            size = item.get("keysize")
            small_rsa = kind == "key" and "rsa" in name and isinstance(size, int) and size < MIN_RSA
            if (fails and BROKEN.search(name)) or small_rsa:
                broken.append(name)
            elif fails:
                weak.append(name)
        if broken or weak:
            out[kind] = {"broken": broken, "weak": weak}
    return out


def _fix(kind: str, names: list[str]) -> str:
    directive = KINDS[kind][1]
    if kind == "key" and any("rsa" in n for n in names):
        return (
            "Remove them from what sshd offers, then reload SSH: put "
            f"`{directive} -{','.join(names)}` in /etc/ssh/sshd_config.d/10-secflash-crypto.conf. "
            "For a small RSA key, make a new one: ssh-keygen -t rsa -b 4096 -f "
            "/etc/ssh/ssh_host_rsa_key (clients will see a changed host key), or use ed25519 only."
        )
    return (
        f"Add `{directive} -{','.join(names)}` (the minus removes them from OpenSSH's defaults) "
        "to /etc/ssh/sshd_config.d/10-secflash-crypto.conf, then `sudo sshd -t && sudo systemctl "
        'reload ssh`. The Server page\'s "SSH: strong algorithms only" step has a full list.'
    )


def findings(data: dict[str, Any], host: str, port: int) -> list[FindingIn]:
    out: list[FindingIn] = []
    banner = str((data.get("banner") or {}).get("raw", ""))[:120]
    for kind, groups in weak_algorithms(data).items():
        label = KINDS[kind][0]
        if groups["broken"]:
            names = groups["broken"]
            out.append(
                FindingIn(
                    check_id=f"server.ssh_audit.{CHECK_IDS[kind]}",
                    category=Category.security,
                    severity=Severity.medium,
                    title=f"SSH offers broken {label} algorithms",
                    location=f"{host}:{port}",
                    summary=f"The server still offers {', '.join(names)}. A client that picks "
                    "one (or an attacker in the middle forcing it) gets a connection that can be "
                    "weakened or read.",
                    evidence={"broken": names, "also_weak": groups["weak"], "banner": banner},
                    fix=_fix(kind, names + groups["weak"]),
                )
            )
        else:
            names = groups["weak"]
            out.append(
                FindingIn(
                    check_id=f"server.ssh_audit.{CHECK_IDS[kind]}",
                    category=Category.security,
                    severity=Severity.info,
                    title=f"SSH offers {label} algorithms ssh-audit marks as weak",
                    location=f"{host}:{port}",
                    summary=f"{', '.join(names)}: not broken in practice today, but ssh-audit "
                    "fails them (NIST curves, SHA-1 MACs and similar). Modern clients don't "
                    "need them.",
                    evidence={"weak": names, "banner": banner},
                    fix=_fix(kind, names),
                )
            )
    cves = [c for c in data.get("cves") or [] if isinstance(c, dict)]
    if cves:
        names = [str(c.get("name", ""))[:40] for c in cves][:20]
        out.append(
            FindingIn(
                check_id="server.ssh_audit.cves",
                category=Category.security,
                severity=Severity.info,
                title=f"SSH version matches {len(cves)} known CVE{'s' if len(cves) != 1 else ''}",
                location=f"{host}:{port}",
                summary="ssh-audit matched the version in the SSH banner to known CVEs. "
                "Debian and Ubuntu patch without changing that version, so check your "
                "distribution's notice before worrying.",
                evidence={"cves": names, "banner": banner},
                fix="Install updates (sudo apt update && sudo apt upgrade) and keep automatic "
                "security patches on.",
            )
        )
    return out
