"""Turns the data map's flagged flows into findings: one per reason and company, with the kinds
of data, the scripts that sent them and the pages, never a value.
Uses: core.findings, worker.jobs.data_map.build. Used by: worker.jobs.page_visit.
"""

from typing import Any

from core.findings import Category, FindingIn, Severity
from worker.jobs.data_map.build import AFTER_NO, BEFORE_CHOICE, ID_IN_ADDRESS, TO_ADVERTISER

KIND_WORDS = {
    "ip": "IP address",
    "page_address": "page address",
    "page_address_id": "page address with an ID in it",
    "visitor_id": "visitor ID",
    "own_cookie": "its own cookie",
    "user_id": "user ID",
    "email": "email address",
    "phone": "phone number",
    "name": "name",
}

_TEXT: dict[str, tuple[str, str, str]] = {
    TO_ADVERTISER: (
        "Personal data reaches {name}, an advertising company",
        "A script on your pages sends data about one person to an advertising company. That "
        "needs the visitor's clear consent and a place in your privacy policy.",
        "Turn the feature that sends it off (advanced matching, user data), or send it only "
        "after consent.",
    ),
    AFTER_NO: (
        "{name} still gets data after the visitor said no",
        "After the reject button was clicked, these requests still went out. A no has to stop "
        "tracking, not only hide the banner.",
        "Wire your consent tool to this tag so it loads only after a yes, and check the tag's "
        "own consent setting.",
    ),
    BEFORE_CHOICE: (
        "{name} gets data before the visitor chose anything",
        "These requests go out on page load, before any consent choice. EU regulators treat "
        "tracking before consent as a breach.",
        "Load this tag only after consent (your consent tool's blocking, or consent mode).",
    ),
    ID_IN_ADDRESS: (
        "A page address with a user ID or email in it is sent to {name}",
        "The address of the page holds an ID or an email, and the tag sends the whole address. "
        "The company can tie its visitor profile to one person in your system.",
        "Keep IDs and emails out of page addresses, or tell the tag to send a cleaned address.",
    ),
}


def data_map_findings(app_url: str, data_map: dict[str, Any]) -> list[FindingIn]:
    names = {d["id"]: d for d in data_map["destinations"]}
    senders = {s["id"]: s for s in data_map["senders"]}
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for flow in data_map["flows"]:
        for flag in flow["flags"]:
            grouped.setdefault((flag, flow["destination"]), []).append(flow)
    out = []
    for (flag, dest_id), flows in grouped.items():
        dest = names[dest_id]
        title, summary, fix = _TEXT[flag]
        pages = list(dict.fromkeys(p for f in flows for p in f["pages"]))
        out.append(
            FindingIn(
                check_id=flag,
                category=Category.privacy,
                severity=Severity.medium,
                title=title.format(name=dest["name"]),
                location=f"{app_url}/#data-map={dest_id}",
                summary=summary,
                evidence={
                    "company": dest["name"],
                    "addresses": dest["hosts"][:5],
                    "data": [
                        {
                            "kind": KIND_WORDS[f["kind"]] + (", hashed" if f["hashed"] else ""),
                            "how_we_know": f["proof"],
                            "found_in": f["where"],
                            "sent_by": senders[f["sender"]]["script"] or "the page itself",
                        }
                        for f in flows[:10]
                    ],
                    "pages": pages[:5],
                },
                fix=fix,
            )
        )
    return out
