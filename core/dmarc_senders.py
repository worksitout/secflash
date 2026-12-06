"""Who sends mail as a domain, from its DMARC report rows: names the service behind a sending
address (from its confirmed host name or the domain of a DKIM signature that passed, never from
an unconfirmed name), groups the rows into senders and counts what passed, what was aligned and
what happened to the rest. A sender with no service name and no message that passed DMARC is an
unknown sender. Pure functions: the worker uses them for the issues, the API for the page.
Uses: ipaddress. Used by: worker.jobs.dmarc (run, findings), app.services.dmarc.
"""

import ipaddress
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date
from typing import Protocol

# (name as shown and as the logo table knows it, host name or DKIM domain endings).
SERVICES: list[tuple[str, tuple[str, ...]]] = [
    ("Google Workspace", ("google.com", "googlemail.com", "gappssmtp.com")),
    ("Microsoft 365", ("outbound.protection.outlook.com", "onmicrosoft.com", "outlook.com")),
    ("SendGrid", ("sendgrid.net", "sendgrid.info")),
    ("Mailchimp", ("mcsv.net", "mcdlv.net", "rsgsv.net", "mandrillapp.com", "mailchimpapp.net")),
    ("Amazon SES", ("amazonses.com",)),
    ("Mailgun", ("mailgun.net", "mailgun.org", "mailgun.info")),
    ("Postmark", ("mtasv.net", "postmarkapp.com", "pmbounces.com")),
    ("Brevo", ("sendinblue.com", "brevo.com", "sender-sib.com", "brevosend.com")),
    ("SparkPost", ("sparkpostmail.com", "sparkpostmail1.com")),
    ("Mailjet", ("mailjet.com", "mjt.lu")),
    ("Zendesk", ("zendesk.com", "zdsys.com")),
    ("Freshdesk", ("freshdesk.com", "freshemail.io")),
    ("Intercom", ("intercom-mail.com", "intercom.io")),
    ("HubSpot", ("hubspotemail.net", "hubspot.com", "hubspotlinks.com")),
    ("Salesforce", ("salesforce.com", "exacttarget.com", "exct.net")),
    ("Klaviyo", ("klaviyomail.com", "klaviyo.com")),
    ("Stripe", ("stripe.com",)),
    ("Shopify", ("shopify.com", "shopifyemail.com")),
    ("GitHub", ("github.com", "github.net")),
    ("Zoho Mail", ("zoho.com", "zoho.eu", "zohomail.com", "zoho.in")),
    ("Fastmail", ("messagingengine.com", "fastmail.com")),
    ("Proton Mail", ("protonmail.ch", "proton.me", "protonmail.com")),
    ("Hostinger", ("hostinger.com", "hostinger.io")),
    ("Resend", ("resend.com", "resend.dev")),
]
# Failures with these reasons were forwarded on the way (a mailing list, a forwarding address):
# they don't make a sender unknown or a service failing.
FORWARDED = frozenset({"forwarded", "mailing_list", "trusted_forwarder"})
_SECOND_LEVEL = frozenset({"co", "com", "net", "org", "ac", "gov", "edu", "ne", "or"})


class RowLike(Protocol):
    source_ip: str
    hostname: str
    service: str
    country: str
    count: int
    spf_aligned: bool
    dkim_aligned: bool
    dkim_pass: bool
    disposition: str
    reason: str
    day: date


def _ends(name: str, suffix: str) -> bool:
    return name == suffix or name.endswith("." + suffix)


def service_for(hostname: str, dkim_domain: str = "") -> str:
    """The service's name, or "" when neither name is one we know."""
    for name in (hostname.lower().rstrip("."), dkim_domain.lower().rstrip(".")):
        if not name:
            continue
        for service, suffixes in SERVICES:
            if any(_ends(name, s) for s in suffixes):
                return service
    return ""


def base_domain(hostname: str) -> str:
    """mail-ed1-f45.google.com -> google.com; out.mail.example.co.uk -> example.co.uk. A close
    guess without the public suffix list, only for grouping and showing."""
    labels = hostname.lower().rstrip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    keep = 3 if labels[-2] in _SECOND_LEVEL and len(labels[-1]) == 2 else 2
    return ".".join(labels[-keep:])


def network(ip: str) -> str:
    """The /24 (IPv4) or /48 (IPv6) the address is in."""
    addr = ipaddress.ip_address(ip)
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


@dataclass
class Sender:
    key: str
    name: str  # the service, or the host's domain, or "" for an unknown sender
    known: bool
    where: str  # what identifies it beside the name: a host domain, or the network
    messages: int = 0
    passed: int = 0
    spf_aligned: int = 0
    dkim_aligned: int = 0
    signed_other: int = 0  # DKIM passed, but for another domain than the From domain
    failed: int = 0
    forwarded: int = 0  # failed after being forwarded
    quarantined: int = 0
    rejected: int = 0
    delivered: int = 0  # failed and still delivered (policy none, or a local override)
    first_failed: date | None = None
    last_failed: date | None = None
    addresses: set[str] = field(default_factory=set)
    countries: Counter[str] = field(default_factory=Counter)

    @property
    def unforwarded_failed(self) -> int:
        return self.failed - self.forwarded

    @property
    def country(self) -> str:
        return self.countries.most_common(1)[0][0] if self.countries else ""

    def add(self, row: RowLike) -> None:
        n = row.count
        self.messages += n
        self.addresses.add(row.source_ip)
        if row.country:
            self.countries[row.country] += n
        self.spf_aligned += n if row.spf_aligned else 0
        self.dkim_aligned += n if row.dkim_aligned else 0
        if row.dkim_pass and not row.dkim_aligned:
            self.signed_other += n
        if row.spf_aligned or row.dkim_aligned:
            self.passed += n
            return
        self.failed += n
        self.forwarded += n if row.reason in FORWARDED else 0
        if row.disposition == "quarantine":
            self.quarantined += n
        elif row.disposition == "reject":
            self.rejected += n
        else:
            self.delivered += n
        self.first_failed = min(self.first_failed or row.day, row.day)
        self.last_failed = max(self.last_failed or row.day, row.day)


def _key(row: RowLike) -> tuple[str, str, str]:
    """(group key, name, where) for one row before we know whether its sender is known."""
    if row.service:
        return f"service:{row.service}", row.service, ""
    if row.hostname:
        base = base_domain(row.hostname)
        return f"host:{base}", base, base
    net = network(row.source_ip)
    return f"net:{net}", "", net


def senders(rows: Iterable[RowLike]) -> list[Sender]:
    """The senders in these rows, most messages first. A sender with a service name, or with any
    message that passed DMARC, is known; the rest are unknown and lose their host name."""
    groups: dict[str, Sender] = {}
    for row in rows:
        key, name, where = _key(row)
        sender = groups.get(key)
        if sender is None:
            sender = groups[key] = Sender(key=key, name=name, known=bool(row.service), where=where)
        sender.add(row)
    for s in groups.values():
        s.known = s.known or s.passed > 0
        if not s.known:
            s.name = ""
        if len(s.addresses) == 1 and not s.known and s.key.startswith("net:"):
            s.where = next(iter(s.addresses))
    return sorted(groups.values(), key=lambda s: (-s.messages, s.key))
