"""Cloudflare: whether anything is protecting a zone. Turns what cloudflare.py read (named fields
only) into findings: no managed WAF rules, no rate limiting rule, Bot Fight Mode off, DNSSEC off, a
low security level, HSTS off, and address records that go around the proxy.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud.cloudflare.
"""

from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import finding

ADDRESS_RECORDS = {"A", "AAAA"}
LOW_LEVELS = {"off": "Off", "essentially_off": "Essentially Off", "low": "Low"}
SBFM_ON = {"block", "managed_challenge"}
FREE = "free"


def _enabled(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rules if r.get("enabled") is not False]


def waf(zone: str, plan: str, rules: list[dict[str, Any]]) -> list[FindingIn]:
    """No managed ruleset is deployed. Free zones can't deploy the big ones, and Cloudflare's free
    ruleset may run without showing here, so on Free this is a note, not a fault."""
    if any(r.get("action") == "execute" for r in _enabled(rules)):
        return []
    if plan == FREE:
        return [
            finding(
                f"cloud.cloudflare.waf_off.{zone}",
                Severity.info,
                f"{zone} shows no managed WAF rules",
                f"cloudflare:{zone}",
                "Managed rules block common attacks before they reach your server. On the Free "
                "plan Cloudflare runs its Free Managed Ruleset by itself, and it may not show "
                "here. The larger Cloudflare Managed and OWASP rulesets need Pro or higher.",
                "Under Security, WAF, Managed rules, check that the Free Managed Ruleset is on. "
                "Nothing more is needed on Free.",
                {"plan": plan},
            )
        ]
    return [
        finding(
            f"cloud.cloudflare.waf_off.{zone}",
            Severity.medium,
            f"{zone} has no managed WAF rules on",
            f"cloudflare:{zone}",
            "Managed rules block common attacks, such as SQL injection and known exploits, "
            "before they reach your server. Your plan includes them, but none is on.",
            "Under Security, WAF, Managed rules, turn on the Cloudflare Managed Ruleset.",
            {"plan": plan},
        )
    ]


def rate_limit(zone: str, rules: list[dict[str, Any]]) -> list[FindingIn]:
    if _enabled(rules):
        return []
    return [
        finding(
            f"cloud.cloudflare.no_rate_limit.{zone}",
            Severity.info,
            f"{zone} has no rate limiting rule",
            f"cloudflare:{zone}",
            "Nothing at Cloudflare slows down someone hammering your login or API.",
            "Under Security, WAF, Rate limiting rules, add one for your login or API path. "
            "Every plan includes at least one rule.",
        )
    ]


def bots(zone: str, config: dict[str, Any]) -> list[FindingIn]:
    """Bot Fight Mode off. Paid plans replace it with Super Bot Fight Mode, which counts as on."""
    if config.get("fight_mode") is not False or config.get("sbfm_definitely_automated") in SBFM_ON:
        return []
    return [
        finding(
            f"cloud.cloudflare.bot_fight_off.{zone}",
            Severity.info,
            f"{zone} has Bot Fight Mode off",
            f"cloudflare:{zone}",
            "Cloudflare isn't challenging traffic it knows comes from bots, such as scrapers "
            "and password guessers.",
            "Turn on Bot Fight Mode under Security, Bots. It's free.",
        )
    ]


def dnssec(zone: str, state: dict[str, Any]) -> list[FindingIn]:
    if state.get("status") != "disabled":
        return []
    return [
        finding(
            f"cloud.cloudflare.dnssec_off.{zone}",
            Severity.info,
            f"{zone} doesn't use DNSSEC",
            f"cloudflare:{zone}",
            "DNS answers for this domain aren't signed, so a resolver can't tell a forged "
            "answer from a real one.",
            "Turn on DNSSEC under DNS, Settings, then add the DS record at your registrar.",
        )
    ]


def settings(zone: str, values: dict[str, Any]) -> list[FindingIn]:
    """Security level and HSTS, from the bulk settings call cloudflare.py already makes."""
    out: list[FindingIn] = []
    place = f"cloudflare:{zone}"
    level = str(values.get("security_level", ""))
    if level in LOW_LEVELS:
        out.append(
            finding(
                f"cloud.cloudflare.security_level.{zone}",
                Severity.info,
                f"{zone} has its security level set to {LOW_LEVELS[level]}",
                place,
                "At this level Cloudflare challenges fewer suspicious visitors than it does by "
                "default.",
                "Set Security Level to Medium under Security, Settings.",
                {"security_level": level},
            )
        )
    header = values.get("security_header")
    hsts = header.get("strict_transport_security") if isinstance(header, dict) else None
    if isinstance(hsts, dict) and hsts.get("enabled") is False:
        out.append(
            finding(
                f"cloud.cloudflare.hsts_off.{zone}",
                Severity.info,
                f"{zone} doesn't send HSTS from Cloudflare",
                place,
                "Without HSTS a browser may try plain HTTP first, where the visit can be read "
                "or sent somewhere else.",
                "Turn on HTTP Strict Transport Security under SSL/TLS, Edge Certificates, once "
                "every subdomain works over HTTPS.",
            )
        )
    return out


def dns_only(zone: str, records: list[dict[str, Any]], reported: set[str]) -> list[FindingIn]:
    """Address records that could go through the proxy and don't, in a zone that proxies something.
    Left out: names already reported as showing the origin, and mail hosts, which can't be
    proxied."""
    mail = {str(r.get("content")).rstrip(".") for r in records if r.get("type") == "MX"}
    names = {
        str(r.get("name"))
        for r in records
        if r.get("type") in ADDRESS_RECORDS and r.get("proxied") is False and r.get("proxiable")
    }
    return [
        finding(
            f"cloud.cloudflare.dns_only.{name}",
            Severity.medium,
            f"{name} goes around Cloudflare",
            f"cloudflare:{zone}",
            "This record points straight at a server, so its address is public and "
            "Cloudflare's firewall, rate limits and DDoS protection never see its traffic.",
            "Turn on the proxy for this record if it serves web traffic. If it can't be "
            "proxied, such as SSH, mark it as expected.",
            {"record": name},
        )
        for name in sorted(names - reported - mail)
    ]
