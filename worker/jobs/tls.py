"""Certificate and domain expiry check: TLS certificate validity and days left, and the
domain's registration expiry from RDAP (the public registry lookup, no WHOIS scraping). Runs in a
scan, and on its own (run_expiry_check) when Gatus's certificate or domain endpoint fails or
recovers, so an issue doesn't wait for the next scan. Both report the same findings.

In a scan, SecFlash's own TLS look (worker.jobs.tls_local, tlsx) adds old TLS versions and weak
ciphers, and names what is wrong with an invalid certificate; SSL Labs' cached grade is kept
beside it. The TLS connections go to an address the SSRF guard checked. RDAP is a public
registry service, not the scan target.
Uses: ssl, httpx, core.targets, core.findings, core.uptime, app.services.findings,
worker.jobs.save, worker.jobs.tls_local. Used by: worker.jobs, oneshot.checks (read_expiry).
"""

import hashlib
import socket
import ssl
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session

from app.services import alert_topics, app_gate
from app.services.findings import record_results
from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, resolve_checked
from core.uptime import has_domain
from worker.jobs import tls_local
from worker.jobs.base import JobContext, site_of
from worker.jobs.save import save

SOURCE = "tls"
CERT_DAYS = 14  # the defaults; the Alerts page can set other numbers
DOMAIN_DAYS = 30
EXPIRY_CHECKS = ("tls.invalid_cert", "tls.cert_expiring", "domain.expiring")
RDAP_BASE = "https://rdap.org/domain/"
SSLLABS_URL = "https://api.ssllabs.com/api/v3/analyze"


def _grade_severity(grade: str) -> Severity:
    """A/A+ is good, B is a note, anything below (C–F, T=untrusted, M=mismatch) is worth fixing."""
    g = grade.upper()
    if g.startswith("A"):
        return Severity.ok
    if g == "B":
        return Severity.info
    return Severity.medium


def ssllabs_finding(status: str, grade: str | None, host: str) -> FindingIn | None:
    """Turn an SSL Labs assessment into a finding. Only a finished (READY) assessment with a grade
    produces one; anything else returns None so the scan never waits on SSL Labs."""
    if status != "READY" or not grade:
        return None
    sev = _grade_severity(grade)
    return FindingIn(
        check_id="tls.grade",
        category=Category.security,
        severity=sev,
        title=f"SSL Labs grade: {grade}",
        location=host,
        summary=(
            "Qualys SSL Labs rates this host's TLS setup "
            + ("well." if sev is Severity.ok else "below an A: weak protocols, ciphers or chain.")
        ),
        evidence={"grade": grade},
        fix=(
            ""
            if sev is Severity.ok
            else "Turn off old TLS versions and weak ciphers and fix the certificate chain; "
            "the full report is at ssllabs.com/ssltest."
        ),
    )


def fetch_ssllabs(host: str, client: httpx.Client) -> FindingIn | None:
    """Ask SSL Labs for a cached grade (fromCache=on). If none is cached it kicks off an assessment
    and returns a not-ready status, which we skip — no polling, so the scan isn't held up. SSL Labs
    is a public service rating the owner's own host, like RDAP; not the scan target itself."""
    try:
        r = client.get(SSLLABS_URL, params={"host": host, "fromCache": "on", "maxAge": "24"})
        r.raise_for_status()
        j = r.json()
        eps = j.get("endpoints") or []
        grade = eps[0].get("grade") if eps and isinstance(eps[0], dict) else None
        return ssllabs_finding(str(j.get("status") or ""), grade, host)
    except (httpx.HTTPError, ValueError):
        return None


def fetch_certificate(host: str, port: int = 443, timeout: float = 10) -> dict[str, Any]:
    """Returns {ok, error, not_after, issuer, protocol, fingerprint, names}. Tries every checked
    address. fingerprint is the SHA-256 of the certificate; names are the host names it covers.

    ok is None when no address could be reached (timeout, no IPv6 route): that says
    nothing about the certificate, so it isn't reported as invalid.
    """
    ctx = ssl.create_default_context()
    last = ""
    for addr in resolve_checked(host, port):
        try:
            with (
                socket.create_connection((addr, port), timeout=timeout) as raw,
                ctx.wrap_socket(raw, server_hostname=host) as tls,
            ):
                cert = tls.getpeercert() or {}
                der = tls.getpeercert(binary_form=True) or b""
                protocol = tls.version()
            break
        except ssl.SSLCertVerificationError as exc:
            return {"ok": False, "error": exc.verify_message or str(exc)}
        except ssl.SSLError as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        except OSError as exc:
            last = f"{type(exc).__name__}: {exc}"
    else:
        return {"ok": None, "error": f"could not connect: {last}"}
    not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(str(cert["notAfter"])), UTC)
    issuer = dict(x[0] for x in cert.get("issuer", ()))  # type: ignore[misc]
    alt_names: Any = cert.get("subjectAltName", ())
    return {
        "ok": True,
        "not_after": not_after.isoformat(),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "protocol": protocol,
        "fingerprint": hashlib.sha256(der).hexdigest(),
        "names": sorted(str(value).lower() for kind, value in alt_names if kind == "DNS"),
    }


def cert_findings(
    url: str, info: dict[str, Any], now: datetime, within: int = CERT_DAYS
) -> list[FindingIn]:
    if info.get("ok") is None:
        return []  # couldn't connect; the uptime check reports that
    if not info.get("ok"):
        return [
            FindingIn(
                check_id="tls.invalid_cert",
                category=Category.uptime,
                severity=Severity.critical,
                title="SSL certificate is not valid",
                location=url,
                summary="Browsers show a full-page warning and most visitors leave.",
                evidence={"error": info.get("error", "")},
                fix="Renew or reissue the certificate for this exact host name.",
            )
        ]
    days = (datetime.fromisoformat(info["not_after"]) - now).days
    if days >= within:
        return []
    return [
        FindingIn(
            check_id="tls.cert_expiring",
            category=Category.uptime,
            severity=Severity.critical if days < 7 else Severity.medium,
            title=f"SSL certificate expires in {max(days, 0)} days",
            location=url,
            summary="When it expires, browsers block the app with a warning.",
            evidence={"not_after": info["not_after"], "issuer": info.get("issuer", "")},
            fix="Check that automatic renewal runs (certbot, Caddy, your host), or renew now.",
        )
    ]


def candidate_domains(host: str) -> list[str]:
    """Registrable-domain guesses without a suffix list: example.com, then example.co.uk."""
    labels = host.lower().rstrip(".").split(".")
    out = []
    for n in (2, 3):
        if len(labels) >= n:
            out.append(".".join(labels[-n:]))
    return out


def fetch_domain_expiry(host: str, client: httpx.Client) -> dict[str, Any]:
    for domain in candidate_domains(host):
        try:
            r = client.get(RDAP_BASE + domain)
        except httpx.HTTPError as exc:
            return {"ok": False, "error": str(exc)}
        if r.status_code == 404:
            continue
        if r.status_code != 200:
            return {"ok": False, "error": f"RDAP status {r.status_code}"}
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "expiration":
                return {"ok": True, "domain": domain, "expires": ev.get("eventDate")}
        return {"ok": False, "domain": domain, "error": "registry gives no expiry date"}
    return {"ok": False, "error": "domain not found in RDAP"}


def domain_findings(
    info: dict[str, Any], now: datetime, within: int = DOMAIN_DAYS
) -> list[FindingIn]:
    if not info.get("ok") or not info.get("expires"):
        return []
    expires = datetime.fromisoformat(str(info["expires"]).replace("Z", "+00:00"))
    days = (expires - now).days
    if days >= within:
        return []
    return [
        FindingIn(
            check_id="domain.expiring",
            category=Category.uptime,
            severity=Severity.critical if days < 7 else Severity.medium,
            title=f"Domain expires in {max(days, 0)} days",
            location=str(info["domain"]),
            summary="If the domain lapses, the app and its email stop working and someone "
            "else can register it.",
            evidence={"expires": info["expires"]},
            fix="Renew the domain at your registrar and turn on auto-renew.",
        )
    ]


def run_tls(ctx: JobContext) -> None:
    url, app_host = site_of(ctx.app)
    parts = urlsplit(url)
    host = parts.hostname or app_host
    now = datetime.now(UTC)
    cert_days, domain_days = expiry_days(ctx.db)
    findings: list[FindingIn] = []
    data: dict[str, Any] = {}
    unchecked: list[str] = []
    if parts.scheme == "https":
        cert = fetch_certificate(host, parts.port or 443)
        data["certificate"] = cert
        findings += cert_findings(url, cert, now, cert_days)
        if cert.get("ok") is None:
            unchecked.append("tls.")
        else:
            local = tls_local.look(host, parts.port or 443)
            data["tlsx"] = {"status": local.status, "versions": _versions(local.record)}
            findings = with_faults(findings, local.record, host) + local.findings
            unchecked += local.unchecked  # tlsx didn't answer these: keep what we knew
    is_ip = host.replace(".", "").isdigit() or ":" in host
    if "." in host and not is_ip:
        with httpx.Client(timeout=15, follow_redirects=True) as client:
            dom = fetch_domain_expiry(host, client)
            # A cached SSL Labs grade for an https host, if one is ready (never blocks the scan).
            graded = fetch_ssllabs(host, client) if parts.scheme == "https" else None
        data["domain"] = dom
        findings += domain_findings(dom, now, domain_days)
        if graded:
            findings.append(graded)
        elif parts.scheme == "https":
            unchecked.append("tls.grade")  # no cached grade this time: keep what we knew
        if not dom.get("ok"):
            unchecked.append("domain.")  # registry lookup failed: keep what we knew
    save(ctx, SOURCE, findings, data, unchecked_checks=unchecked)


def _versions(record: dict[str, Any] | None) -> list[str]:
    return [str(v) for v in (record or {}).get("version_enum") or []]


def with_faults(
    findings: list[FindingIn], record: dict[str, Any] | None, host: str
) -> list[FindingIn]:
    """The invalid-certificate finding, with what tlsx says is wrong with the certificate."""
    if record is None:
        return findings
    found = tls_local.faults(record, host)
    for f in findings:
        if f.check_id == "tls.invalid_cert" and found:
            f.evidence = {**(f.evidence or {}), "faults": found}
            f.summary = f"{f.summary} What is wrong: {', '.join(found)}."
    return findings


def expiry_days(db: Session) -> tuple[int, int]:
    """How many days before a certificate and a domain expire they become an issue: the numbers
    set on the Alerts page."""
    return (
        alert_topics.number(db, alert_topics.CERT_DAYS),
        alert_topics.number(db, alert_topics.DOMAIN_DAYS),
    )


def read_expiry(
    url: str, host: str, now: datetime, cert_days: int = CERT_DAYS, domain_days: int = DOMAIN_DAYS
) -> tuple[list[FindingIn], list[str]]:
    """Read the certificate (an https address) and the domain's expiry; no SSL Labs grade.
    Returns the findings and the check_id prefixes that couldn't be read this time."""
    parts = urlsplit(url)
    findings: list[FindingIn] = []
    unchecked: list[str] = []
    if parts.scheme == "https":
        try:
            cert = fetch_certificate(host, parts.port or 443)
        except TargetBlocked as exc:  # the next config sync drops or keeps it; nothing to retry
            cert = {"ok": None, "error": str(exc)}
        findings += cert_findings(url, cert, now, cert_days)
        if cert.get("ok") is None:
            unchecked.append("tls.")
    if has_domain(host):
        with httpx.Client(timeout=15, follow_redirects=True) as client:
            dom = fetch_domain_expiry(host, client)
        findings += domain_findings(dom, now, domain_days)
        if not dom.get("ok"):
            unchecked.append("domain.")
    return findings, unchecked


def run_expiry_check(ctx: JobContext) -> None:
    """A Gatus certificate or domain endpoint failed, was reminded of, or recovered. That alone
    proves nothing: a site that's down or a failed lookup fails those endpoints too. So read both
    here and report what's really there, under the scan's source and locations, so it's the same
    issue a scan finds and no alert goes out twice. Only these checks are closed: SSL Labs' grade
    isn't asked for here, and the time on the Overview tile stays that of the last scan."""
    app = ctx.app
    if not app_gate.is_open(ctx.db, app):
        return
    url, app_host = site_of(app)
    host = urlsplit(url).hostname or app_host
    findings, unchecked = read_expiry(url, host, datetime.now(UTC), *expiry_days(ctx.db))
    record_results(
        ctx.db,
        app,
        SOURCE,
        findings,
        unchecked_checks=unchecked,
        keep_open=lambda f: f.check_id not in EXPIRY_CHECKS,
    )
