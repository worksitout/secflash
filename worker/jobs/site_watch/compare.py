"""Compares one page as it is now with its baseline and says which hijack signals it shows. No
network and no database: facts in, findings and the next baseline out.

What rolls forward and what doesn't: the title and the two sketches follow the page from one quiet
look to the next, so the page is always compared with how it was a look ago ("changed at once"),
and stay put while a signal is up, so the finding stays open until the page is back or someone
says the change is theirs. Forms, script hosts and marks never join the baseline by themselves:
each is new until it is accepted.

Uses: worker.jobs.site_watch (page, findings), worker.jobs.attack_surface (registrable domain).
Used by: worker.jobs.site_watch.run, app.services.site_watch.
"""

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from core.findings import FindingIn
from worker.jobs.attack_surface import _root_domain
from worker.jobs.site_watch import findings as say
from worker.jobs.site_watch.page import PageFacts, similarity

# "No longer the same site" needs all three at once: another title, under a fifth of the text's
# three-word runs still there, and under a third of the layout's tag runs still there.
#   Text: an edited page, a new post on a blog's front page or a new product row keeps its
#   header, menu and footer words, which alone are well over a fifth of most pages. A page
#   someone replaced keeps next to nothing (unrelated pages measure 0 to 5%).
#   Layout: a deploy keeps the same template, so most tag runs stay (70% and up). Unrelated
#   pages still share common runs (div div div, ul li a), which is why this bar is higher than
#   the text's: two different sites measure 5 to 25%.
#   Title: a redesign that keeps the site's name in the title stays quiet whatever else moved.
# Chosen to stay quiet when unsure: a real redesign with a new title still trips it, and the
# finding says so.
TEXT_IN_COMMON_MAX = 0.2
LAYOUT_IN_COMMON_MAX = 0.33


@dataclass(frozen=True)
class Site:
    name: str
    host: str


@dataclass
class Known:
    """What the app's baselines and earlier scans already hold, across its pages."""

    forms: set[str] = field(default_factory=set)  # "password|host"
    hosts: set[str] = field(default_factory=set)  # script hosts


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def same_site(a: str, b: str) -> bool:
    """Whether two hosts belong to one site: the same host, or the same registrable domain
    (www.shop.example and pay.shop.example). An IP address or a bare name is only itself."""
    if not a or not b:
        return False
    if a == b:
        return True
    if _is_ip(a) or _is_ip(b) or "." not in a or "." not in b:
        return False
    return _root_domain(a) == _root_domain(b)


def _title_key(title: str) -> str:
    return " ".join(title.casefold().split())


def marks(facts: PageFacts, site: Site, own: set[str]) -> dict[str, FindingIn]:
    """The defacement and phishing marks on the page now, by a key that names the mark."""
    out: dict[str, FindingIn] = {}
    page = facts.page or facts.url

    def is_own(host: str) -> bool:
        return any(same_site(host, o) for o in own)

    words = facts.defaced_words()
    if words:
        out[f"defaced:{words}"] = say.defaced(page, words, facts.title)
    label = _root_domain(site.host).split(".")[0] if not _is_ip(site.host) else ""
    own_names = [n for n in (site.name, label) if n]
    brands = [
        b
        for b in facts.brands()
        if not any(b.replace(" ", "").lower() in n.replace(" ", "").lower() for n in own_names)
    ]
    asks_password = any(kind == "password" for kind, _ in facts.forms)
    if brands and asks_password and not any(facts.mentions(n) for n in own_names):
        out["brand_login:" + ",".join(brands)] = say.brand_login(page, brands, facts.title)
    for host in facts.frame_hosts:
        if not is_own(host):
            out[f"frame:{host}"] = say.frame(page, host)
    if facts.refresh_host and not is_own(facts.refresh_host):
        out[f"refresh:{facts.refresh_host}"] = say.meta_refresh(page, facts.refresh_host)
    return out


def seen_state(
    facts: PageFacts, site: Site, baseline: dict[str, Any] | None = None
) -> dict[str, Any]:
    """What a look keeps of the page: PageFacts.state() plus the marks on it."""
    own = {site.host, str((baseline or {}).get("host") or "")} - {""}
    return {**facts.state(), "marks": sorted(marks(facts, site, own))}


def compare(
    baseline: dict[str, Any], facts: PageFacts, site: Site, known: Known
) -> tuple[list[FindingIn], dict[str, Any]]:
    """The findings the page shows against its baseline, and the baseline for the next look.
    An empty baseline (a first look) is quiet and becomes what the page is now."""
    page = facts.page or facts.url
    now = seen_state(facts, site, baseline)
    if not baseline:
        return [], now
    own = {site.host, str(baseline.get("host") or "")} - {""}

    def is_own(host: str) -> bool:
        return any(same_site(host, o) for o in own)

    found: list[FindingIn] = []
    before_host = str(baseline.get("host") or "")
    if now["host"] != before_host and not is_own(now["host"]):
        # Every visitor lands on another site. What that site shows isn't this app's page, so
        # nothing else is compared.
        return [say.redirects_away(page, before_host, now["host"])], baseline

    text = similarity(list(baseline.get("text") or []), facts.text)
    layout = similarity(list(baseline.get("tags") or []), facts.tags)
    replaced = (
        _title_key(facts.title) != _title_key(str(baseline.get("title") or ""))
        and text < TEXT_IN_COMMON_MAX
        and layout < LAYOUT_IN_COMMON_MAX
    )
    if replaced:
        found.append(
            say.not_same_site(page, str(baseline.get("title") or ""), facts.title, text, layout)
        )

    kinds_on_site = {k.split("|", 1)[0] for k in known.forms if is_own(k.split("|", 1)[1])}
    for kind, host in facts.forms:
        if f"{kind}|{host}" in known.forms:
            continue
        if not is_own(host):
            found.append(say.offsite_form(page, kind, host))
        elif kind not in kinds_on_site:
            found.append(say.new_form(page, kind))

    if not replaced:  # a replaced page's scripts are part of that one story
        for host in facts.script_hosts:
            if not is_own(host) and host not in known.hosts:
                found.append(say.new_script_host(page, host))

    accepted = set(baseline.get("marks") or [])
    found.extend(f for key, f in marks(facts, site, own).items() if key not in accepted)

    keep = ("title", "host", "text", "tags") if replaced else ()
    following = {k: v for k, v in now.items() if k in ("title", "host", "text", "tags")}
    return found, {**baseline, **following, **{k: baseline.get(k) for k in keep}}


def accept(baseline: dict[str, Any], seen: dict[str, Any]) -> dict[str, Any]:
    """The baseline once someone said the change is theirs: the page as last seen, with every
    form, script host and mark it had before or has now."""

    def both(key: str) -> list[str]:
        return sorted(set(baseline.get(key) or []) | set(seen.get(key) or []))

    merged = {key: both(key) for key in ("forms", "hosts", "marks")}
    return {**baseline, **seen, **merged}
