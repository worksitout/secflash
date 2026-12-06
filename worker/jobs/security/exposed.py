"""Exposed files: our own short list (.env, .git, backups, server-status, phpinfo...) with
content checks and soft-404 handling, plus Nuclei with the allowed tags only.

An app that answers 200 to any path ("soft 404") is handled by comparing content with a
random path's answer instead of trusting the status code. The app's custom request header goes
with both (Nuclei's -H, kept on the app's host by -fhr).
Uses: core.targets, core.findings, worker.jobs.security.nuclei, worker.jobs.app_header,
worker.jobs.save.
Used by: worker.jobs (kind "exposed").
"""

import hashlib
import re
import secrets
from typing import Any

import httpx

from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, check_url_resolved, get_capped, guarded_client
from worker.jobs.app_header import header_for
from worker.jobs.base import JobContext, JobSkipped, site_of
from worker.jobs.save import save
from worker.jobs.security.nuclei import run_nuclei

SOURCE = "exposed"
MAX_BODY = 200_000

# path, what it is, content signature (regex on the first 200 KB), severity
CANDIDATES: list[tuple[str, str, str, Severity]] = [
    (
        "/.env",
        "Environment file with settings and passwords",
        r"(?m)^[A-Z][A-Z0-9_]{2,}=",
        Severity.critical,
    ),
    (
        "/.git/HEAD",
        "Git repository (source code and history)",
        r"^ref: refs/|^[0-9a-f]{40}\s*$",
        Severity.critical,
    ),
    ("/.git/config", "Git repository config", r"\[core\]", Severity.critical),
    ("/.svn/entries", "Subversion repository", r"^\d+\s*$|<wc-entries", Severity.critical),
    ("/.DS_Store", "macOS folder listing", r"Bud1", Severity.medium),
    ("/backup.zip", "Backup archive", r"^PK\x03\x04", Severity.critical),
    ("/backup.sql", "Database dump", r"(?i)(CREATE TABLE|INSERT INTO)", Severity.critical),
    ("/dump.sql", "Database dump", r"(?i)(CREATE TABLE|INSERT INTO)", Severity.critical),
    ("/wp-config.php.bak", "WordPress config backup", r"DB_PASSWORD", Severity.critical),
    ("/server-status", "Apache server status page", r"Apache Server Status", Severity.medium),
    ("/phpinfo.php", "PHP info page", r"phpinfo\(\)|PHP Version", Severity.medium),
]


def _fingerprint(body: bytes) -> str:
    return hashlib.sha256(re.sub(rb"\s+", b"", body[:MAX_BODY])).hexdigest()


def soft404_baseline(client: httpx.Client, base: str) -> dict[str, Any]:
    path = f"/secflash-{secrets.token_hex(8)}"
    try:
        r, body = get_capped(client, base + path, MAX_BODY)
    except httpx.HTTPError:
        return {"soft404": False}
    return {
        "soft404": r.status_code == 200,
        "fp": _fingerprint(body),
        "length": len(body),
    }


def check_candidates(client: httpx.Client, base: str) -> tuple[list[FindingIn], dict[str, Any]]:
    baseline = soft404_baseline(client, base)
    out: list[FindingIn] = []
    for path, what, sig, sev in CANDIDATES:
        url = base + path
        try:
            r, body = get_capped(client, url, MAX_BODY, follow_redirects=False)
        except httpx.HTTPError:
            continue
        if r.status_code != 200 or not body:
            continue
        if baseline.get("soft404") and _fingerprint(body) == baseline.get("fp"):
            continue
        text = body.decode("latin-1")
        if not re.search(sig, text):
            continue
        out.append(
            FindingIn(
                check_id="exposed." + re.sub(r"[^A-Za-z0-9]+", "_", path).strip("_"),
                category=Category.security,
                severity=sev,
                title=f"Public file: {path}",
                location=url,
                summary=f"{what} can be downloaded by anyone.",
                evidence={
                    "status": r.status_code,
                    "bytes": len(body),
                    "content_type": r.headers.get("content-type", ""),
                },
                fix=f"Delete {path} from the web root, or block it in the server config "
                "(e.g. Nginx: location ~ /\\. { deny all; }). If it held passwords or keys, "
                "change them.",
            )
        )
    return out, baseline


def run_exposed(ctx: JobContext) -> None:
    app = ctx.app
    app_url, _ = site_of(app)
    try:
        check_url_resolved(app_url + "/", app.allowed_ports)
    except TargetBlocked as exc:
        raise JobSkipped(f"blocked by the SSRF guard: {exc}") from exc
    header = header_for(app)
    with guarded_client(app.allowed_ports, timeout=15, scoped_header=header) as client:
        findings, baseline = check_candidates(client, app_url)
    nuclei_findings, nuclei_info = run_nuclei(app_url, header)
    # Our own checks win where both found the same file.
    own = {f.location for f in findings}
    findings += [f for f in nuclei_findings if f.location not in own]
    save(
        ctx,
        SOURCE,
        findings,
        {"soft404": baseline.get("soft404", False), **nuclei_info},
        # Nuclei missing or without templates says nothing about its old findings.
        unchecked_checks=[] if nuclei_info.get("nuclei") == "ran" else ["nuclei."],
    )
