"""Merges a visit's sightings into the stored data map: the senders (scripts), the companies data
goes to, and one flow per kind of data between them, with how we know, the consent phases it was
seen in and why it needs a look. An address no list knows keeps its own name, marked unknown.
Uses: worker.jobs.data_map (analyse, decode, kinds, tools), worker.jobs (entities, geo).
Used by: worker.jobs.page_visit.
"""

from typing import Any
from urllib.parse import urlsplit

from worker.jobs.data_map import kinds
from worker.jobs.data_map.analyse import Sighting
from worker.jobs.data_map.decode import Tool, tool_for_script
from worker.jobs.data_map.known import FORMS
from worker.jobs.data_map.tools import TOOLS
from worker.jobs.entities import entity_for, is_third_party
from worker.jobs.geo import EU_EEA, country

VERSION = 1
PHASES = ("before", "after_no", "after_yes")
HASHED = {"sha256", "sha1", "md5", "hashed"}
MAX_PAGES = 5
_FORM_RANK = {form: i for i, form in enumerate((*FORMS, "hashed"))}
_TOOL = {tool.id: tool for tool in TOOLS}

# Why a flow needs a look. Each is also a check id (worker.jobs.data_map.findings).
TO_ADVERTISER = "privacy.personal_data_to_advertiser"
AFTER_NO = "privacy.sent_after_no"
BEFORE_CHOICE = "privacy.sent_before_choice"
ID_IN_ADDRESS = "privacy.id_in_page_address"


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _named(tool: Tool | None, host: str) -> tuple[str, str, bool]:
    """(id, name, unknown) for a script's or a request's host."""
    if tool is not None:
        return f"tool:{tool.id}", tool.name, False
    entity = entity_for(host)
    if entity:
        return f"company:{entity['name']}", str(entity["name"]), False
    return f"host:{host}", host, True


def _sender(chain: tuple[str, ...], app_host: str) -> dict[str, Any]:
    script = chain[-1] if chain else ""
    host = _host(script)
    if not script or not is_third_party(host, app_host):
        return {"id": "own", "name": "", "script": script, "own": True, "unknown": False, "via": []}
    key, name, unknown = _named(tool_for_script(TOOLS, script), host)
    via = [
        _named(tool_for_script(TOOLS, s), _host(s))[1]
        for s in chain[:-1]
        if is_third_party(_host(s), app_host)
    ]
    return {
        "id": key,
        "name": name,
        "script": script,
        "own": False,
        "unknown": unknown,
        # Who loaded it, outermost first, without repeating itself.
        "via": [v for v in dict.fromkeys(via) if v != name],
    }


def _destination(sighting: Sighting, host_ips: dict[str, str]) -> dict[str, Any]:
    tool = _TOOL.get(sighting.tool)
    entity = entity_for(sighting.host) or {}
    key, name, unknown = _named(tool, sighting.host)
    code = country(host_ips[sighting.host]) if sighting.host in host_ips else None
    return {
        "id": key,
        "name": name,
        "company": "" if unknown else str(entity.get("company") or name),
        "category": tool.category if tool else str(entity.get("category", "")),
        "hosts": [sighting.host],
        "country": code,
        "in_eu": (code in EU_EEA) if code else None,
        "unknown": unknown,
    }


def _flags(flow: dict[str, Any], category: str) -> list[str]:
    kind = flow["kind"]
    out = []
    if kind in kinds.PERSONAL and kind != kinds.PAGE_ADDRESS_ID and category == "ad":
        out.append(TO_ADVERTISER)
    if kind == kinds.PAGE_ADDRESS_ID:
        out.append(ID_IN_ADDRESS)
    tracks = kind in kinds.IDENTIFYING or category in kinds.TRACKING_CATEGORIES
    if tracks and "after_no" in flow["phases"]:
        out.append(AFTER_NO)
    if tracks and "before" in flow["phases"]:
        out.append(BEFORE_CHOICE)
    return out


def build(
    sightings: list[Sighting],
    *,
    app_host: str,
    host_ips: dict[str, str],
    consent: dict[str, Any],
    searched: list[str],
    skipped: int,
) -> dict[str, Any]:
    """The stored data map. consent: what the consent visits found (worker.jobs.consent_visit);
    searched: the kinds of known values looked for; skipped: requests over the cap, not examined."""
    senders: dict[str, dict[str, Any]] = {}
    destinations: dict[str, dict[str, Any]] = {}
    flows: dict[tuple[str, str, str, bool], dict[str, Any]] = {}
    for s in sightings:
        sender = senders.setdefault(_sender(s.chain, app_host)["id"], _sender(s.chain, app_host))
        made = _destination(s, host_ips)
        dest = destinations.setdefault(made["id"], made)
        if s.host not in dest["hosts"]:
            dest["hosts"].append(s.host)
        if s.consent:
            dest.setdefault("google_consent", {})[s.phase] = dict(s.consent)
        hashed = s.form in HASHED
        flow = flows.setdefault(
            (sender["id"], dest["id"], s.kind, hashed),
            {
                "source": kinds.SOURCE_OF[s.kind],
                "sender": sender["id"],
                "destination": dest["id"],
                "kind": s.kind,
                "hashed": hashed,
                "form": s.form,
                "proof": s.proof,
                "where": [],
                "phases": [],
                "pages": [],
                "page_count": 0,
                "requests": 0,
            },
        )
        flow["requests"] += 1
        if s.proof == "proven":
            flow["proof"] = "proven"
        if _FORM_RANK.get(s.form, 99) < _FORM_RANK.get(flow["form"], 99):
            flow["form"] = s.form
        if s.where not in flow["where"] and len(flow["where"]) < 3:
            flow["where"].append(s.where)
        if s.phase not in flow["phases"]:
            flow["phases"].append(s.phase)
        if s.page not in flow["pages"]:
            flow["page_count"] += 1
            if len(flow["pages"]) < MAX_PAGES:
                flow["pages"].append(s.page)
    out = []
    for flow in flows.values():
        flow["phases"].sort(key=PHASES.index)
        flow["flags"] = _flags(flow, destinations[flow["destination"]]["category"])
        out.append(flow)
    # Flows that need a look first, then the strongest proof, then by name: a stable order.
    out.sort(key=lambda f: (not f["flags"], f["proof"] != "proven", f["destination"], f["kind"]))
    return {
        "version": VERSION,
        "consent": consent,
        "searched": searched,
        "skipped": skipped,
        "senders": sorted(senders.values(), key=lambda s: (not s["own"], s["name"].lower())),
        "destinations": sorted(destinations.values(), key=lambda d: d["name"].lower()),
        "flows": out,
    }
