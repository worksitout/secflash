"""Turns what one page visit saw into findings and the privacy data kept with it: cookie flags
and third-party cookies before consent, browser storage (key names and the kind of data, never
values), the data flow map and data sent outside the EU, mixed content and new or risky scripts.
Cookies are named by what they are for and who sets them (worker.jobs.cookie_names). Pure
functions on the visit's data; no browser and no database.
Uses: core.findings, worker.jobs (cookie_names, entities, geo). Used by: worker.jobs.page_visit.
"""

import re
from typing import Any

from core.findings import Category, FindingIn, Severity
from worker.jobs.cookie_names import TRACKING, cookie_info, purpose_words
from worker.jobs.entities import entity_for, is_third_party
from worker.jobs.geo import EU_EEA, country, network

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
TOKEN_KEY_RE = re.compile(r"token|auth|session|jwt|secret|password|api[_-]?key|access", re.I)


def cookie_findings(
    page_url: str, final_url: str, app_host: str, cookies: list[dict[str, Any]]
) -> list[FindingIn]:
    out = []
    https = final_url.startswith("https://")
    third = [c for c in cookies if is_third_party(c.get("domain", "").lstrip("."), app_host)]
    for c in cookies:
        dom = c.get("domain", "").lstrip(".")
        if is_third_party(dom, app_host):
            continue
        name = c.get("name", "")
        missing = []
        if https and not c.get("secure"):
            missing.append("Secure")
        if not c.get("httpOnly") and _looks_like_session(name):
            missing.append("HttpOnly")
        if c.get("sameSite") in (None, "None") and not c.get("secure"):
            missing.append("SameSite")
        if missing:
            out.append(
                FindingIn(
                    check_id="cookies.weak_flags",
                    category=Category.security,
                    severity=Severity.medium if _looks_like_session(name) else Severity.info,
                    title=f"Cookie {name} is missing {', '.join(missing)}",
                    location=f"{page_url}#cookie={name}",
                    summary="Session cookies without these flags can be read by scripts or sent "
                    "over plain http or to other apps.",
                    evidence={
                        "cookie": name,
                        "domain": c.get("domain"),
                        "secure": c.get("secure"),
                        "httpOnly": c.get("httpOnly"),
                        "sameSite": c.get("sameSite"),
                    },
                    fix="Set the cookie with Secure; HttpOnly; SameSite=Lax (or Strict).",
                )
            )
    out += before_consent(page_url, cookies, third)
    return out


def _named(c: dict[str, Any]) -> dict[str, Any]:
    """A cookie row for the evidence, with what it is for and who sets it when the Open Cookie
    Database knows its name."""
    row: dict[str, Any] = {"name": c.get("name"), "domain": c.get("domain")}
    info = cookie_info(str(c.get("name") or ""))
    if info:
        row |= {
            "used_for": purpose_words(info["purpose"]),
            "set_by": info["company"],
            "product": info["product"],
        }
    return row


def before_consent(
    page_url: str, cookies: list[dict[str, Any]], third: list[dict[str, Any]]
) -> list[FindingIn]:
    """Cookies from other companies on page load: third-party cookies, and analytics or ad
    cookies their scripts put on your own domain (Google Analytics' _ga, Meta's _fbp), known by
    name from the Open Cookie Database. Each row says what the cookie is for and who sets it."""
    own, products = [], set()
    for c in cookies:
        info = cookie_info(str(c.get("name") or "")) if c not in third else None
        if info and info["purpose"] in TRACKING:
            own.append(c)
            products.add(info["product"])
    if not third and not own:
        return []
    rows = [_named(c) for c in [*third, *own][:30]]
    total = len(third) + len(own)
    title = (
        f"{len(third)} third-party cookies set before any consent"
        if not own
        else f"{total} cookies from other companies set before any consent"
    )
    summary = (
        "Cookies from other companies are set as soon as the page loads, before the visitor "
        "agrees. EU regulators (e.g. Spain's AEPD) treat that as a breach."
    )
    if own:
        n = len(own)
        are = "are" if n != 1 else "is"
        summary += f" {n} of them {are} on your own domain, put there by {_list(sorted(products))}."
    known = [r for r in rows if r.get("used_for")]
    if known:
        counts: dict[str, int] = {}
        for r in known:
            counts[r["used_for"]] = counts.get(r["used_for"], 0) + 1
        what = ", ".join(f"{n} for {w}" for w, n in sorted(counts.items(), key=lambda x: -x[1]))
        summary += f" What they are for: {what}."
    return [
        FindingIn(
            check_id="cookies.third_party_before_consent",
            category=Category.privacy,
            severity=Severity.medium,
            title=title,
            location=page_url,
            summary=summary,
            evidence={"cookies": rows},
            fix="Load these tags only after consent (consent mode or your banner's blocking).",
        )
    ]


def _list(names: list[str]) -> str:
    if len(names) <= 1:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def storage_items(storage: dict[str, Any]) -> list[dict[str, str]]:
    """Every stored key with what kind of data it holds (jwt, token, email or other)."""
    items = []
    for area in ("local", "session"):
        for key, value in (storage.get(area) or {}).items():
            text = str(value)
            if JWT_RE.search(text):
                kind = "jwt"
            elif TOKEN_KEY_RE.search(key) and len(text) >= 16:
                kind = "token"
            elif EMAIL_RE.search(text):
                kind = "email"
            else:
                kind = "other"
            items.append({"area": area, "key": key[:200], "kind": kind})
    return items


def storage_findings(page_url: str, items: list[dict[str, str]]) -> list[FindingIn]:
    risky = [i for i in items if i["kind"] in ("jwt", "token")]
    personal = [i for i in items if i["kind"] == "email"]
    if not risky and not personal:
        return []
    where = {"local": "localStorage", "session": "sessionStorage"}
    return [
        FindingIn(
            check_id="privacy.browser_storage",
            category=Category.privacy,
            severity=Severity.medium if risky else Severity.info,
            title=(
                "Login token kept in browser storage"
                if risky
                else "Personal data kept in browser storage"
            ),
            location=page_url,
            summary=(
                "Any script on the page can read browser storage, third-party ones included. A "
                "token there can be stolen by one bad script; personal data can be read by "
                "every tag on the page."
            ),
            evidence={
                "keys": [
                    {"where": where[i["area"]], "key": i["key"], "looks_like": i["kind"]}
                    for i in (risky + personal)[:20]
                ]
            },
            fix=(
                "Keep login sessions in an HttpOnly cookie (scripts can't read those) and don't "
                "store personal data in the browser unless it has to be there."
            ),
        )
    ]


def data_flow(requests: list[dict[str, Any]], host_ips: dict[str, str]) -> list[dict[str, Any]]:
    """Each third party the page talked to: who owns it, which country its server is in and which
    network owns the server's address (a cloud or hosting company, an ISP)."""
    hosts = sorted({r["host"] for r in requests if r.get("third_party") and r.get("host")})
    out = []
    for host in hosts:
        ent = entity_for(host) or {}
        ip = host_ips.get(host)
        code = country(ip) if ip else None
        out.append(
            {
                "host": host,
                "owner": ent.get("name", ""),
                "company": ent.get("company", ""),
                "category": ent.get("category", ""),
                "country": code,
                "network": network(ip) if ip else None,
                "in_eu": (code in EU_EEA) if code else None,
                "requests": sum(1 for r in requests if r.get("host") == host),
            }
        )
    return out


def outside_eu_finding(app_url: str, flows: list[dict[str, Any]]) -> list[FindingIn]:
    outside = [f for f in flows if f["in_eu"] is False]
    if not outside:
        return []
    names = sorted({f["company"] or f["host"] for f in outside})
    plural = "companies" if len(names) != 1 else "company"
    return [
        FindingIn(
            check_id="privacy.data_outside_eu",
            category=Category.privacy,
            severity=Severity.info,
            title=(
                f"Visitors' browsers send data to {len(names)} {plural} with servers outside the EU"
            ),
            location=f"{app_url}/#data-flow",
            summary=(
                "Under GDPR, sending personal data (even IP addresses) outside the EU needs a "
                "legal basis such as the EU-US Data Privacy Framework or standard contractual "
                "clauses. A server's country isn't the company's home: check both."
            ),
            evidence={
                "companies": [
                    {
                        "company": f["company"] or f["host"],
                        "host": f["host"],
                        "country": f["country"],
                        **({"network": f["network"]} if f.get("network") else {}),
                    }
                    for f in outside[:30]
                ]
            },
            fix=(
                "List these companies in your privacy policy, check each has a transfer basis, "
                "and remove the ones you don't need."
            ),
        )
    ]


def _looks_like_session(name: str) -> bool:
    n = name.lower()
    return any(k in n for k in ("sess", "sid", "auth", "token", "login", "jwt", "remember"))


def mixed_content_findings(
    page_url: str, final_url: str, requests: list[dict[str, Any]]
) -> list[FindingIn]:
    if not final_url.startswith("https://"):
        return []
    insecure = [r for r in requests if r["url"].startswith("http://")]
    if not insecure:
        return []
    active = [
        r for r in insecure if r["type"] in ("script", "stylesheet", "xhr", "fetch", "document")
    ]
    return [
        FindingIn(
            check_id="mixed_content",
            category=Category.security,
            severity=Severity.critical if active else Severity.medium,
            title=f"{len(insecure)} files load over plain http on an https page",
            location=page_url,
            summary="Anything loaded over http can be read or changed on the way; browsers block "
            "or upgrade some of it, which breaks the page.",
            evidence={"urls": [r["url"] for r in insecure[:20]]},
            fix="Change these addresses to https:// (or protocol-relative to your own files).",
        )
    ]


def script_findings(
    page_url: str, sensitive: bool, scripts: list[dict[str, Any]], previous_hosts: set[str] | None
) -> list[FindingIn]:
    out = []
    third = [s for s in scripts if s["third_party"]]
    if previous_hosts is not None:
        for host in sorted({s["host"] for s in third} - previous_hosts):
            s = next(x for x in third if x["host"] == host)
            out.append(
                FindingIn(
                    check_id="scripts.new_third_party",
                    category=Category.scripts,
                    severity=Severity.medium if sensitive else Severity.info,
                    title=f"New script source {host}"
                    + (" on a login or checkout page" if sensitive else ""),
                    location=f"{page_url}#script-host={host}",
                    summary="A script from a domain this page didn't load before. This is how "
                    "card-skimming attacks show up.",
                    evidence={
                        "url": s["url"],
                        "owner": s["owner"] or "unknown",
                        "bytes": s["bytes"],
                    },
                    fix="If you didn't add it, find which tag or plugin did and remove it.",
                )
            )
    if sensitive:
        risky = [s for s in third if s["in_main_frame"]]
        if risky:
            out.append(
                FindingIn(
                    check_id="scripts.third_party_on_sensitive_page",
                    category=Category.scripts,
                    severity=Severity.medium,
                    title=f"{len(risky)} third-party scripts can read this login or payment form",
                    location=page_url,
                    summary="These run in the main page, so they can read what visitors type.",
                    evidence={"scripts": [{"url": s["url"], "owner": s["owner"]} for s in risky]},
                    fix="Remove the ones you don't need here, add Subresource Integrity (SRI) to "
                    "the rest, and limit them with a Content Security Policy.",
                )
            )
    return out
