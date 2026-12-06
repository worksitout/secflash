"""Email domain checks (DNS only): SPF, DKIM at common selectors, DMARC, MTA-STS, and a
plain verdict: can someone send email pretending to be this domain?

Uses: dnspython, core.findings, worker.jobs.save. Used by: worker.jobs.
analyse() takes a lookup function so tests don't need DNS.
"""

import re
from collections.abc import Callable
from typing import Any

import dns.exception
import dns.resolver

from core.findings import Category, FindingIn, Severity
from worker.jobs.base import JobContext, site_of
from worker.jobs.save import save

SOURCE = "email_dns"
COMMON_SELECTORS = ["google", "selector1", "selector2", "k1", "default", "s1", "s2", "mail", "dkim"]
COMMON_SELECTORS += ["hostingermail-a", "hostingermail-b", "hostingermail-c", "resend"]
SPF_LOOKUP_LIMIT = 10

# Words in the MX hosts or the SPF record that name a mail provider -> the DKIM selectors that
# provider is known to use. Selectors can't be listed in DNS, so this only picks likelier names.
PROVIDER_SELECTORS: list[tuple[tuple[str, ...], list[str]]] = [
    (("google.com", "googlemail.com"), ["google"]),
    (("outlook.com", "protection.outlook"), ["selector1", "selector2"]),
    (("hostinger",), ["hostingermail-a", "hostingermail-b", "hostingermail-c"]),
    (("amazonses.com", "resend"), ["resend"]),
    (("zoho.",), ["zoho", "zmail"]),
    (("sendgrid.net",), ["s1", "s2"]),
    (("mailgun.org",), ["k1", "smtp", "mailo"]),
    (("postmarkapp.com",), ["pm", "20210112"]),
    (("mandrillapp.com", "mcsv.net", "mailchimp"), ["mandrill", "k2", "k3"]),
    (("messagingengine.com",), ["fm1", "fm2", "fm3"]),
    (("protonmail", "proton.me"), ["protonmail", "protonmail2", "protonmail3"]),
]

Lookup = Callable[[str, str], list[str]]


def dns_lookup(name: str, rtype: str) -> list[str]:
    """TXT records joined into strings; MX as host names. Empty list when none."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 8
    try:
        answer = resolver.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        raise
    out = []
    for r in answer:
        if rtype == "TXT":
            out.append(b"".join(r.strings).decode(errors="replace"))
        elif rtype == "MX":
            out.append(str(r.exchange).rstrip("."))
        else:
            out.append(r.to_text())
    return out


def likely_selectors(mx: list[str], spf: list[str]) -> list[str]:
    """DKIM selectors the domain's mail provider is known to use, from its MX hosts and SPF."""
    text = " ".join([*mx, *spf]).lower()
    out: list[str] = []
    for words, names in PROVIDER_SELECTORS:
        if any(w in text for w in words):
            out += names
    return list(dict.fromkeys(out))


def mail_domain(host: str) -> str:
    host = host.lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def _f(
    check: str, sev: Severity, title: str, loc: str, summary: str, ev: dict[str, Any], fix: str
) -> FindingIn:
    return FindingIn(
        check_id=f"email.{check}",
        category=Category.email,
        severity=sev,
        title=title,
        location=loc,
        summary=summary,
        evidence=ev,
        fix=fix,
    )


def count_spf_lookups(
    record: str, lookup: Lookup, depth: int = 0, seen: set[str] | None = None
) -> int:
    """DNS lookups an SPF check costs (include, a, mx, ptr, exists, redirect), recursively."""
    seen = seen if seen is not None else set()
    total = 0
    for term in record.split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            total += 1
            target = t.split(":", 1)[1] if ":" in t else t.split("=", 1)[1]
            if depth < 10 and target not in seen:
                seen.add(target)
                sub = [r for r in lookup(target, "TXT") if r.lower().startswith("v=spf1")]
                if sub:
                    total += count_spf_lookups(sub[0], lookup, depth + 1, seen)
        elif t in ("a", "mx", "ptr") or t.startswith(("a:", "mx:", "ptr:", "exists:", "a/", "mx/")):
            total += 1
    return total


def parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def analyse(
    domain: str, lookup: Lookup, selectors: list[str]
) -> tuple[list[FindingIn], dict[str, Any]]:
    out: list[FindingIn] = []
    mx = lookup(domain, "MX")
    sends_mail = bool(mx)
    data: dict[str, Any] = {"domain": domain, "mx": mx}

    # SPF
    spf = [r for r in lookup(domain, "TXT") if r.lower().startswith("v=spf1")]
    data["spf"] = spf
    spf_strict = False
    if not spf:
        out.append(
            _f(
                "spf_missing",
                Severity.medium,
                "No SPF record",
                domain,
                "Nothing tells mail servers which servers may send email for this domain.",
                {"txt": "no v=spf1 record"},
                "Add a TXT record. If the domain sends no email: v=spf1 -all. Otherwise list "
                "your senders, e.g. v=spf1 include:_spf.google.com ~all",
            )
        )
    elif len(spf) > 1:
        out.append(
            _f(
                "spf_multiple",
                Severity.medium,
                "More than one SPF record",
                domain,
                "With two SPF records, mail servers treat SPF as broken.",
                {"records": spf},
                "Merge them into one v=spf1 record.",
            )
        )
    else:
        rec = spf[0]
        m = re.search(r"([-~?+]?)all\b", rec)
        qual = m.group(1) if m else None
        if m is None and "redirect=" not in rec:
            out.append(
                _f(
                    "spf_no_all",
                    Severity.medium,
                    "SPF record doesn't end in -all or ~all",
                    domain,
                    "Servers not on the list aren't rejected.",
                    {"record": rec},
                    "End the record with -all (reject) or ~all (mark as suspicious).",
                )
            )
        elif qual in ("+", "") and m is not None:
            out.append(
                _f(
                    "spf_pass_all",
                    Severity.critical,
                    "SPF allows every server (+all)",
                    domain,
                    "Any server in the world may send email as this domain.",
                    {"record": rec},
                    "Replace +all with -all or ~all.",
                )
            )
        elif qual == "?":
            out.append(
                _f(
                    "spf_neutral",
                    Severity.medium,
                    "SPF ends in ?all (neutral)",
                    domain,
                    "Mail from unlisted servers isn't treated as suspicious.",
                    {"record": rec},
                    "Use -all or ~all.",
                )
            )
        else:
            spf_strict = True
        n = count_spf_lookups(rec, lookup)
        data["spf_lookups"] = n
        if n > SPF_LOOKUP_LIMIT:
            spf_strict = False
            out.append(
                _f(
                    "spf_too_many_lookups",
                    Severity.medium,
                    f"SPF needs {n} DNS lookups (limit is 10)",
                    domain,
                    "Past 10 lookups SPF fails, so real email may be marked as spam.",
                    {"record": rec, "lookups": n},
                    "Remove unused includes or flatten them into ip4:/ip6: ranges.",
                )
            )

    # DKIM
    found = []
    tried = list(dict.fromkeys(selectors + likely_selectors(mx, spf) + COMMON_SELECTORS))
    for sel in tried:
        recs = [r for r in lookup(f"{sel}._domainkey.{domain}", "TXT") if "p=" in r]
        if recs:
            found.append(sel)
    data["dkim_selectors_found"] = found
    data["dkim_selectors_tried"] = tried
    if not found and sends_mail:
        out.append(
            _f(
                "dkim_not_found",
                Severity.info,
                "No DKIM key found at the selectors we tried",
                domain,
                "A DKIM key can only be looked up by its selector name, and the names can't be "
                f"listed. We tried {len(tried)}: {', '.join(tried)}. Your provider may use "
                "another name, so this doesn't mean there is no DKIM.",
                {"tried": tried},
                "Turn on DKIM signing at your email provider, or add your selector name in "
                "App settings so we check it.",
            )
        )

    # DMARC
    dmarc = [r for r in lookup(f"_dmarc.{domain}", "TXT") if r.lower().startswith("v=dmarc1")]
    data["dmarc"] = dmarc
    policy = ""
    if not dmarc:
        out.append(
            _f(
                "dmarc_missing",
                Severity.critical,
                "No DMARC record",
                f"_dmarc.{domain}",
                "Mail servers get no instruction to reject email that fakes your domain.",
                {"txt": "no v=DMARC1 record"},
                'Start with: _dmarc TXT "v=DMARC1; p=none; rua=mailto:you@yourdomain", '
                "read the reports for a few weeks, then move to p=quarantine or p=reject.",
            )
        )
    else:
        tags = parse_tags(dmarc[0])
        policy = tags.get("p", "").lower()
        data["dmarc_policy"] = policy
        if policy not in ("quarantine", "reject"):
            out.append(
                _f(
                    "dmarc_none",
                    Severity.medium,
                    f"DMARC set to p={policy or 'none'}",
                    f"_dmarc.{domain}",
                    "DMARC only reports; email faking your domain is still delivered.",
                    {"record": dmarc[0]},
                    "Once reports look clean, change p=none to p=quarantine, then p=reject.",
                )
            )
        if "rua" not in tags:
            out.append(
                _f(
                    "dmarc_no_rua",
                    Severity.info,
                    "DMARC sends no reports",
                    f"_dmarc.{domain}",
                    "Without rua you can't see who sends as you.",
                    {"record": dmarc[0]},
                    "Add rua=mailto:dmarc@yourdomain to the record.",
                )
            )

    # MTA-STS
    sts = [r for r in lookup(f"_mta-sts.{domain}", "TXT") if r.lower().startswith("v=stsv1")]
    data["mta_sts"] = bool(sts)
    if sends_mail and not sts:
        out.append(
            _f(
                "mta_sts_missing",
                Severity.info,
                "No MTA-STS",
                domain,
                "Email coming to you can be downgraded to unencrypted in transit.",
                {},
                "Publish an MTA-STS policy (_mta-sts TXT record plus "
                "https://mta-sts.yourdomain/.well-known/mta-sts.txt).",
            )
        )

    protected = policy in ("quarantine", "reject") and (spf_strict or bool(found))
    data["verdict"] = "cannot" if protected else "can"
    data["verdict_text"] = (
        "Someone cannot send email pretending to be you."
        if protected
        else "Someone can send email pretending to be you."
    )
    return out, data


def run_email_dns(ctx: JobContext) -> None:
    _, host = site_of(ctx.app)
    domain = mail_domain(host)
    if domain.replace(".", "").isdigit() or "." not in domain:
        save(ctx, SOURCE, [], {"domain": domain, "skipped": "not a domain name"})
        return
    findings, data = analyse(domain, dns_lookup, list(ctx.app.dkim_selectors or []))
    save(ctx, SOURCE, findings, data)
