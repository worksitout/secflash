"""The issues the DMARC reports raise, from the last 30 days of report rows: unknown servers
sending as the domain, a known service whose mail fails DMARC, and a known service that signs with
its own DKIM key so only SPF carries it. Evidence holds senders (addresses or networks, host
domains, countries) and counts, never an email address. Mail failed after forwarding doesn't count.
Uses: core.findings, core.dmarc_senders. Used by: worker.jobs.dmarc.run.
"""

import re
from collections.abc import Iterable

from core.dmarc_senders import RowLike, Sender, senders
from core.findings import Category, FindingIn, Severity

SOURCE = "dmarc_reports"
UNKNOWN = "email.dmarc_report_unknown_sender"
SERVICE_FAILS = "email.dmarc_report_service_fails"
DKIM_UNALIGNED = "email.dmarc_report_dkim_unaligned"
MIN_UNKNOWN = 5  # failed messages before an unknown sender counts
MIN_SERVICE = 10  # messages before a service's results count
PASS_SHARE = 0.9  # a service passing less than this fails
MAX_LISTED = 10


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _day(s: Sender, first: bool) -> str:
    d = s.first_failed if first else s.last_failed
    return d.isoformat() if d else ""


def _unknown(domain: str, found: list[Sender]) -> FindingIn:
    messages = sum(s.unforwarded_failed for s in found)
    listed = [
        {
            "sender": s.where,
            "addresses": len(s.addresses),
            "messages": s.unforwarded_failed,
            "country": s.country,
            "first": _day(s, True),
            "last": _day(s, False),
        }
        for s in found[:MAX_LISTED]
    ]
    n = len(found)
    return FindingIn(
        check_id="email.dmarc_report_unknown_sender",
        category=Category.email,
        severity=Severity.medium,
        title=f"Unknown servers send mail as {domain}",
        location=domain,
        summary=f"{n} sender{'s' if n != 1 else ''} that aren't a service you use sent "
        f"{messages:,} messages as {domain} in the last 30 days, and they failed SPF and DKIM.",
        evidence={"senders": n, "messages": messages, "listed": listed},
        fix="If one of them is yours, set up SPF or DKIM for it. Keep DMARC at p=quarantine or "
        "p=reject so the rest stays out of inboxes.",
    )


def _service_fails(domain: str, s: Sender) -> FindingIn:
    share = round(100 * s.passed / s.messages, 1)
    return FindingIn(
        check_id="email.dmarc_report_service_fails",
        category=Category.email,
        severity=Severity.medium,
        title=f"{s.name} mail fails DMARC for {domain}",
        location=f"{domain}#{_slug(s.name)}",
        summary=f"Only {share}% of the {s.messages:,} messages {s.name} sent as {domain} in the "
        f"last 30 days passed DMARC. {s.unforwarded_failed:,} failed SPF and DKIM alignment.",
        evidence={
            "service": s.name,
            "messages": s.messages,
            "failed": s.unforwarded_failed,
            "passed_percent": share,
        },
        fix=f"Turn on DKIM signing with {domain} in {s.name}, or add it to SPF with a return-path "
        "on your domain.",
    )


def _dkim_unaligned(domain: str, s: Sender) -> FindingIn:
    return FindingIn(
        check_id="email.dmarc_report_dkim_unaligned",
        category=Category.email,
        severity=Severity.info,
        title=f"{s.name} signs mail with its own DKIM key, not yours",
        location=f"{domain}#{_slug(s.name)}",
        summary=f"{s.name}'s {s.messages:,} messages as {domain} pass DMARC on SPF alone: their "
        "DKIM signature is for another domain. Forwarded copies will fail.",
        evidence={"service": s.name, "messages": s.messages, "signed_other": s.signed_other},
        fix=f"Set up an authenticated sending domain in {s.name} and publish its DKIM records.",
    )


def findings_for(domain: str, rows: Iterable[RowLike]) -> list[FindingIn]:
    out: list[FindingIn] = []
    found = senders(rows)
    unknown = [s for s in found if not s.known and s.unforwarded_failed >= MIN_UNKNOWN]
    if unknown:
        unknown.sort(key=lambda s: -s.unforwarded_failed)
        out.append(_unknown(domain, unknown))
    for s in found:
        if (
            not s.known
            or not s.name
            or s.messages < MIN_SERVICE
            or not s.key.startswith("service:")
        ):
            continue
        if s.passed < PASS_SHARE * s.messages and s.unforwarded_failed >= MIN_SERVICE:
            out.append(_service_fails(domain, s))
        elif s.dkim_aligned == 0 and s.signed_other >= PASS_SHARE * s.messages:
            out.append(_dkim_unaligned(domain, s))
    return out


__all__ = ["DKIM_UNALIGNED", "SERVICE_FAILS", "SOURCE", "UNKNOWN", "findings_for"]
