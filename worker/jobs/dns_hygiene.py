"""DNS hygiene: CAA (which certificate authorities may issue for the domain), DNSSEC (is the domain
signed: a DS record at the parent), and for a domain that receives mail TLS-RPT and the MTA-STS
policy file itself (the _mta-sts record alone is the email_dns check's job).

DNS lookups, plus one HTTPS GET of https://mta-sts.<domain>/.well-known/mta-sts.txt when the
domain publishes an _mta-sts record: through the SSRF guard pinned to that one host, no redirects
(RFC 8461 forbids them), 64 KB at most. A lookup that times out or fails (SERVFAIL) is "couldn't
check": that kind's older finding stays open. An app on a hosting platform's shared domain
(vercel.app, github.io...) skips CAA and DNSSEC: the platform runs that zone, not the owner.
Uses: dnspython, core.targets, worker.jobs.email_dns (mail_domain), worker.jobs.attack_surface
(registrable domain), worker.jobs.save. Used by: worker.jobs (kind "dns_hygiene").
analyse() takes a lookup and a fetch function so tests need no DNS or internet.
"""

import re
from collections.abc import Callable
from typing import Any

import dns.exception
import dns.resolver
import httpx

from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked, get_capped, guarded_client
from worker.jobs.attack_surface import SHARED_SUFFIXES, _root_domain
from worker.jobs.base import JobContext, site_of
from worker.jobs.email_dns import mail_domain
from worker.jobs.save import save

SOURCE = "dns_hygiene"
POLICY_MAX = 64_000  # RFC 8461 section 3.2: senders may stop reading a policy past 64 KB

# A lookup answers the records as strings, [] when there are none, None when it couldn't tell.
Lookup = Callable[[str, str], list[str] | None]
# A fetch answers (status, content type, body text) or raises httpx.HTTPError / TargetBlocked.
Fetch = Callable[[str], tuple[int, str, str]]
MTA_STS_IDS = ["email.mta_sts_policy_bad", "email.mta_sts_testing"]
_COUNTRY = re.compile(r"^(co|com|org|net|ac|gov)\.[a-z]{2}$")


def dns_lookup(name: str, rtype: str) -> list[str] | None:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 8
    try:
        answer = resolver.resolve(name, rtype, search=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout):
        return None
    out = []
    for r in answer:
        if rtype == "TXT":
            out.append(b"".join(r.strings).decode(errors="replace"))
        elif rtype == "MX":
            out.append(str(r.exchange).rstrip(".").lower())
        else:
            out.append(r.to_text())
    return out


def fetch_policy(url: str) -> tuple[int, str, str]:
    """GET the MTA-STS policy: guarded, pinned to its own host, no redirects."""
    host = url.split("://", 1)[1].split("/", 1)[0]
    with guarded_client([], timeout=10, follow_redirects=False, only_hosts=[host]) as client:
        r, body = get_capped(client, url, POLICY_MAX)
    return r.status_code, r.headers.get("content-type", ""), body.decode("utf-8", "replace")


def on_platform(root: str) -> bool:
    """Whether the registrable domain is a name on a hosting platform's shared domain."""
    suffix = ".".join(root.split(".")[-2:])
    return root != suffix and suffix in SHARED_SUFFIXES and not _COUNTRY.match(suffix)


def _f(
    cid: str, sev: Severity, title: str, loc: str, summary: str, ev: dict[str, Any], fix: str
) -> FindingIn:
    return FindingIn(
        check_id=cid,
        category=Category.email,
        severity=sev,
        title=title,
        location=loc,
        summary=summary,
        evidence=ev,
        fix=fix,
    )


def parse_policy(text: str) -> dict[str, Any]:
    """An MTA-STS policy's fields (RFC 8461 section 3.2): version, mode, max_age and mx list."""
    out: dict[str, Any] = {"mx": []}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = (p.strip() for p in line.split(":", 1))
        k = k.lower()
        if k == "mx":
            out["mx"].append(v.lower().rstrip("."))
        elif k in ("version", "mode", "max_age"):
            out[k] = v
    return out


def mx_covered(mx: str, patterns: list[str]) -> bool:
    """RFC 8461 section 4.1: an exact name, or *.example.com matching one leftmost label."""
    for p in patterns:
        if p == mx:
            return True
        if p.startswith("*.") and "." in mx and mx.split(".", 1)[1] == p[2:]:
            return True
    return False


def policy_problems(status: int, ctype: str, policy: dict[str, Any], mx: list[str]) -> list[str]:
    """What is wrong with a fetched policy, in plain words; [] when it is fine."""
    if status != 200:
        return [f"the policy file answered {status}, not 200"]
    out: list[str] = []
    if not ctype.lower().startswith("text/plain"):
        out.append(f"served as {ctype or 'no content type'}, not text/plain")
    if policy.get("version") != "STSv1":
        out.append("no 'version: STSv1' line")
    if policy.get("mode") not in ("enforce", "testing", "none"):
        out.append("no valid 'mode:' line (enforce, testing or none)")
    if not str(policy.get("max_age", "")).isdigit():
        out.append("no valid 'max_age:' line")
    if policy.get("mode") in ("enforce", "testing"):
        missing = [m for m in mx if not mx_covered(m, policy["mx"])]
        if missing:
            out.append(f"mail servers not listed in the policy: {', '.join(missing)}")
    return out


def analyse(
    host: str, lookup: Lookup, fetch: Fetch
) -> tuple[list[FindingIn], dict[str, Any], list[str]]:
    """Findings, the result data and the check_ids that couldn't be checked this run."""
    host = host.lower().rstrip(".")
    root = _root_domain(host)
    mail = mail_domain(host)
    out: list[FindingIn] = []
    unchecked: list[str] = []
    data: dict[str, Any] = {"domain": root, "mail_domain": mail}

    if on_platform(root):
        data["zone"] = "hosting platform's domain: CAA and DNSSEC are the platform's"
    else:
        # CAA: the closest name up the tree that has records decides (RFC 8659 section 3).
        labels = host.split(".")
        names = [".".join(labels[i:]) for i in range(host.count(".") - root.count(".") + 1)]
        caa: list[str] | None = []
        for name in names:
            caa = lookup(name, "CAA")
            if caa is None or caa:
                break
        if caa is None:
            unchecked.append("dns.caa_missing")
        else:
            data["caa"] = caa
            if not caa:
                out.append(
                    _f(
                        "dns.caa_missing",
                        Severity.info,
                        "No CAA record",
                        root,
                        "Any certificate authority may issue a certificate for this domain. A "
                        "CAA record limits that to the ones you use.",
                        {"names_checked": names},
                        f'Add a CAA record at {root}, e.g. 0 issue "letsencrypt.org", one line '
                        "per authority you use.",
                    )
                )
        # DNSSEC: a signed domain has a DS record at its parent zone.
        ds = lookup(root, "DS")
        if ds is None:
            unchecked.append("dns.dnssec_off")
        else:
            data["dnssec"] = bool(ds)
            if not ds:
                out.append(
                    _f(
                        "dns.dnssec_off",
                        Severity.info,
                        "DNSSEC is not turned on",
                        root,
                        "The domain's DNS answers aren't signed (no DS record at the parent), so "
                        "a resolver can't tell a forged answer from a real one.",
                        {"ds_records": 0},
                        "Turn on DNSSEC at your DNS host, then add the DS record it gives you at "
                        "your registrar (many do both with one switch).",
                    )
                )

    mx = lookup(mail, "MX")
    if mx is None:
        unchecked += ["email.tlsrpt_missing", *MTA_STS_IDS]
        return out, data, unchecked
    data["mx"] = mx

    # TLS-RPT: only matters for a domain that receives mail.
    if mx:
        rpt = lookup(f"_smtp._tls.{mail}", "TXT")
        if rpt is None:
            unchecked.append("email.tlsrpt_missing")
        else:
            rpt = [r for r in rpt if r.lower().startswith("v=tlsrptv1")]
            data["tls_rpt"] = bool(rpt)
            if not rpt:
                out.append(
                    _f(
                        "email.tlsrpt_missing",
                        Severity.info,
                        "No TLS-RPT record",
                        f"_smtp._tls.{mail}",
                        "Mail servers that fail to deliver to you over TLS have nowhere to "
                        "report it, so a downgrade or a broken certificate goes unnoticed.",
                        {"txt": "no v=TLSRPTv1 record"},
                        f'Add a TXT record at _smtp._tls.{mail}: "v=TLSRPTv1; '
                        f'rua=mailto:tls-reports@{mail}".',
                    )
                )

    # MTA-STS policy file: only when the domain says it has one (_mta-sts record).
    sts = lookup(f"_mta-sts.{mail}", "TXT")
    if sts is None:
        unchecked += MTA_STS_IDS
        return out, data, unchecked
    if not [r for r in sts if r.lower().startswith("v=stsv1")]:
        data["mta_sts"] = "no _mta-sts record"
        return out, data, unchecked
    url = f"https://mta-sts.{mail}/.well-known/mta-sts.txt"
    try:
        status, ctype, text = fetch(url)
    except (httpx.HTTPError, TargetBlocked) as exc:
        status, ctype, text = 0, "", ""
        problems = [f"the policy file couldn't be fetched ({type(exc).__name__})"]
    else:
        policy = parse_policy(text)
        problems = policy_problems(status, ctype, policy, mx)
        data["mta_sts_mode"] = policy.get("mode", "")
    if problems:
        out.append(
            _f(
                "email.mta_sts_policy_bad",
                Severity.medium,
                "MTA-STS policy file is broken",
                url,
                "The _mta-sts record promises a policy, but senders can't use the file: "
                + "; ".join(problems)
                + ". Senders then ignore MTA-STS, or in enforce mode may refuse to deliver.",
                {"status": status, "content_type": ctype, "problems": problems},
                "Serve the file over HTTPS at that address as text/plain with version, mode, "
                "every mx and max_age, then change the id in the _mta-sts record.",
            )
        )
    elif data.get("mta_sts_mode") in ("testing", "none"):
        mode = data["mta_sts_mode"]
        out.append(
            _f(
                "email.mta_sts_testing",
                Severity.info,
                f"MTA-STS is in {mode} mode",
                url,
                "Senders read the policy but still deliver over an unencrypted or unverified "
                "connection when TLS fails, so it doesn't protect mail yet.",
                {"mode": mode},
                "Once TLS-RPT reports look clean, change mode to enforce and update the id in "
                "the _mta-sts record.",
            )
        )
    return out, data, unchecked


def run_dns_hygiene(ctx: JobContext) -> None:
    host = site_of(ctx.app)[1].lower().rstrip(".")
    if host.replace(".", "").isdigit() or "." not in host or ":" in host:
        save(ctx, SOURCE, [], {"domain": host, "skipped": "not a domain name"})
        return
    findings, data, unchecked = analyse(host, dns_lookup, fetch_policy)
    save(ctx, SOURCE, findings, data, unchecked_checks=unchecked)
