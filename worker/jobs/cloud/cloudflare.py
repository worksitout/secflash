"""Cloudflare, with a read-only API token: SSL mode, Always Use HTTPS and minimum TLS per zone
that proxies something, DNS
records that aren't proxied but share an address with one that is (the origin behind Cloudflare),
and the reads for the protection checks. WAF, rate limiting, bots and DNSSEC each need a permission
older tokens lack: without it that part says so and the rest runs. The account's own parts are in
cloudflare_account (R2 buckets) and cloudflare_people (members, API tokens). Only ever sends GET
requests. Each zone's result also keeps which names go through the proxy (`names`), for the
attack surface map and the Inventory's Domains.

Uses: worker.jobs.cloud (base, cloudflare_api, cloudflare_account, cloudflare_people,
cloudflare_protection). Used by: worker.jobs.cloud.
"""

from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import cloudflare_account as account
from worker.jobs.cloud import cloudflare_people as people
from worker.jobs.cloud import cloudflare_protection as protection
from worker.jobs.cloud import found
from worker.jobs.cloud.base import Missing, Skipped, api_client, finding, unique
from worker.jobs.cloud.cloudflare_api import BASE, all_pages, result
from worker.jobs.cloud.watch import Watch

SSL_WEAK = {"off": Severity.critical, "flexible": Severity.medium}
OLD_TLS = {"1.0", "1.1"}
ADDRESS_RECORDS = protection.ADDRESS_RECORDS
WAF_PHASE = "http_request_firewall_managed"
RATE_PHASE = "http_ratelimit"
# The settings compared between two checks: what each is called, and whether a change alerts.
WATCHED = {
    "ssl": ("SSL mode", True),
    "min_tls_version": ("minimum TLS version", False),
    "always_use_https": ("Always Use HTTPS", False),
    "security_level": ("security level", False),
}


def _result(client: httpx.Client, path: str) -> dict[str, Any]:
    return result(client, path) or {}


def _rules(client: httpx.Client, zone_id: Any, phase: str) -> list[dict[str, Any]]:
    """The rules deployed in one phase. A zone with none set up answers 404: none, not an error."""
    try:
        ruleset = _result(client, f"zones/{zone_id}/rulesets/phases/{phase}/entrypoint")
    except Missing:
        return []
    return ruleset.get("rules") or []


def _protection(
    client: httpx.Client, skipped: Skipped, zone: dict[str, Any], proxying: bool
) -> list[FindingIn]:
    """The parts that need their own permission. A zone that proxies nothing gets no WAF, rate
    limit or bot check: Cloudflare sees none of its traffic."""
    zone_id, name = zone.get("id"), str(zone.get("name"))
    out: list[FindingIn] = []
    if proxying:
        plan = str((zone.get("plan") or {}).get("legacy_id") or "")
        managed = skipped.read(
            "WAF managed rules",
            "Zone WAF: Read",
            [f"cloud.cloudflare.waf_off.{name}"],
            partial(_rules, client, zone_id, WAF_PHASE),
        )
        limits = skipped.read(
            "Rate limiting rules",
            "Zone WAF: Read",
            [f"cloud.cloudflare.no_rate_limit.{name}"],
            partial(_rules, client, zone_id, RATE_PHASE),
        )
        bots = skipped.read(
            "Bot Fight Mode",
            "Bot Management: Read",
            [f"cloud.cloudflare.bot_fight_off.{name}"],
            partial(_result, client, f"zones/{zone_id}/bot_management"),
        )
        out += protection.waf(name, plan, managed) if managed is not None else []
        out += protection.rate_limit(name, limits) if limits is not None else []
        out += protection.bots(name, bots) if bots is not None else []
    if zone.get("type", "full") == "full":  # a partial zone's DNS, and its DNSSEC, live elsewhere
        signed = skipped.read(
            "DNSSEC",
            "DNS: Read",
            [f"cloud.cloudflare.dnssec_off.{name}"],
            partial(_result, client, f"zones/{zone_id}/dnssec"),
        )
        out += protection.dnssec(name, signed) if signed is not None else []
    return out


def _settings_findings(zone: str, settings: dict[str, Any]) -> list[FindingIn]:
    out: list[FindingIn] = []
    place = f"cloudflare:{zone}"
    ssl = str(settings.get("ssl", ""))
    if ssl in SSL_WEAK:
        out.append(
            finding(
                f"cloud.cloudflare.ssl_mode.{zone}",
                SSL_WEAK[ssl],
                f"{zone} uses SSL mode {ssl.capitalize()}",
                place,
                "Traffic between Cloudflare and your server isn't protected, so visitors see a "
                "padlock over a connection that isn't fully encrypted.",
                "Give the server a certificate (a free Origin Certificate works), then set SSL "
                "mode to Full (strict).",
                {"ssl": ssl},
            )
        )
    if settings.get("always_use_https") == "off":
        out.append(
            finding(
                f"cloud.cloudflare.always_https.{zone}",
                Severity.info,
                f"{zone} doesn't force HTTPS",
                place,
                "Visitors arriving over plain HTTP stay on it unless your app redirects them.",
                "Turn on Always Use HTTPS under SSL/TLS, Edge Certificates.",
            )
        )
    if str(settings.get("min_tls_version", "")) in OLD_TLS:
        version = settings["min_tls_version"]
        out.append(
            finding(
                f"cloud.cloudflare.min_tls.{zone}",
                Severity.medium,
                f"{zone} still allows TLS {version}",
                place,
                "TLS 1.0 and 1.1 are retired and have known weaknesses.",
                "Set Minimum TLS Version to 1.2 under SSL/TLS, Edge Certificates.",
                {"min_tls_version": version},
            )
        )
    return out


def _origin_findings(zone: str, records: list[dict[str, Any]]) -> list[FindingIn]:
    addresses = [r for r in records if r.get("type") in ADDRESS_RECORDS]
    proxied = {r.get("content") for r in addresses if r.get("proxied")}
    out: list[FindingIn] = []
    for record in addresses:
        if record.get("proxied") or record.get("content") not in proxied:
            continue
        name = str(record.get("name"))
        out.append(
            finding(
                f"cloud.cloudflare.origin_exposed.{name}",
                Severity.medium,
                f"{name} shows the address behind Cloudflare",
                f"cloudflare:{zone}",
                "This record isn't proxied but points at the same address as a proxied one, so "
                "anyone can find your origin and go around Cloudflare's protection.",
                "Turn on the proxy for this record, or move it to another address.",
                {"record": name},
            )
        )
    return out


def _watch_zone(watch: Watch, zone: dict[str, Any], settings: dict[str, Any]) -> None:
    """Notes the zone's watched settings, to compare with the next check."""
    for key, (label, notable) in WATCHED.items():
        if isinstance(settings.get(key), str):
            title = f"{zone.get('name')}: {label}"
            watch.note(f"zone.{zone.get('id')}.{key}", title, settings[key], notable=notable)


def proxied_names(records: list[dict[str, Any]]) -> dict[str, bool]:
    """Record name -> whether it goes through Cloudflare's proxy, for the records that point a
    name somewhere (A, AAAA, CNAME). A name with one record around the proxy counts as around."""
    out: dict[str, bool] = {}
    for record in records:
        if record.get("type") not in (*ADDRESS_RECORDS, "CNAME"):
            continue
        name = str(record.get("name") or "").rstrip(".").lower()
        if name:
            out[name] = out.get(name, True) and bool(record.get("proxied"))
    return out


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    findings: list[FindingIn] = []
    rows: list[dict[str, Any]] = []
    skipped = Skipped()
    watch = Watch()
    with api_client(BASE, token) as client:
        zones = all_pages(client, "zones")
        for zone in zones:
            zone_id, name = zone.get("id"), str(zone.get("name"))
            raw = result(client, f"zones/{zone_id}/settings") or []
            settings = {str(s.get("id")): s.get("value") for s in raw}
            _watch_zone(watch, zone, settings)
            records = all_pages(client, f"zones/{zone_id}/dns_records")
            proxied = sum(1 for r in records if r.get("proxied"))
            exposed = _origin_findings(name, records)
            findings += exposed
            if proxied:
                # SSL mode, forced HTTPS and the TLS floor only act on traffic Cloudflare
                # carries: a zone that proxies nothing gets none of them.
                findings += _settings_findings(name, settings)
                shown = {str(f.evidence.get("record")) for f in exposed}
                findings += protection.settings(name, settings)
                findings += protection.dns_only(name, records, shown)
            findings += _protection(client, skipped, zone, bool(proxied))
            rows.append(
                {
                    "name": name,
                    "ssl": settings.get("ssl"),
                    "records": len(records),
                    "proxied": proxied,
                    "names": proxied_names(records),
                }
            )
        accounts = account.account_ids(client, zones)
        findings += account.check(client, skipped, accounts)
        findings += people.check(client, skipped, accounts)
        sites = [found.app(z.get("name"), z.get("name")) for z in zones]
        sites += account.pages_sites(client, skipped, accounts)
    data = {
        "zones": rows,
        "skipped": skipped.as_data(),
        "watch": watch.as_data(),
        "found": found.listed(sites),
    }
    return unique(findings), data
