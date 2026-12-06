"""The places one leaked key was committed in, as stored in a code-secret finding's evidence
(`places`: file, line, commit, date, link, in_newest_commit; `places_count`: how many there are,
which can be more than the list keeps). Reads them back for text output and for scope checks, and
skips anything malformed. A finding with no list is its own one place. file_lines gives every
code finding's places as "file:line", a pattern finding's from its `lines` (its `places` is a
count there), for exports.
Uses: the standard library only.
Used by: worker.jobs (code_scan, code_mobile, github_issue_text), app.services (report_rows,
finding_adopt), app.mcptools.export.
"""

import re
from typing import Any

# A grouped finding's location is "<repo>#key:<id>": the id names the key, it is never the key.
KEY_LOCATION = re.compile(r"#key:[0-9a-f]{16}$")


def places(evidence: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The stored places; for a finding without the list, the one its evidence names."""
    ev = evidence or {}
    stored = ev.get("places")
    if isinstance(stored, list):
        found = [p for p in stored if isinstance(p, dict) and p.get("file")]
        if found:
            return found
    return [ev] if ev.get("file") else []


def file_lines(evidence: dict[str, Any] | None) -> list[str]:
    """Every place of a code finding as "file:line": a leaked key's places, or a pattern
    finding's lines in its one file (evidence `lines`; its `places` is only how many)."""
    ev = evidence or {}
    lines = ev.get("lines")
    if ev.get("file") and isinstance(lines, list) and lines:
        return [f"{ev['file']}:{n}" for n in lines if isinstance(n, int)]
    return [f"{p['file']}:{p['line']}" if p.get("line") else str(p["file"]) for p in places(ev)]


def shown_place(location: str, evidence: dict[str, Any] | None) -> str:
    """A finding's location for people: a grouped key's "<repo>#key:<id>" becomes its main file,
    "<repo>/<file>"; any other location comes back as it is."""
    file = (evidence or {}).get("file")
    if file and KEY_LOCATION.search(location):
        return f"{KEY_LOCATION.sub('', location)}/{file}"
    return location


def places_count(evidence: dict[str, Any] | None) -> int:
    """How many places the key is in: the true count, also when the list was cut short."""
    n = (evidence or {}).get("places_count")
    listed = len(places(evidence))
    return n if isinstance(n, int) and n > listed else listed


def more_places(evidence: dict[str, Any] | None) -> str:
    """ " and 3 more places" for a key in four places; "" for a key in one."""
    more = places_count(evidence) - 1
    return f" and {more} more place{'s' if more != 1 else ''}" if more > 0 else ""


def place_lines(evidence: dict[str, Any] | None) -> list[str]:
    """One line per place: "file:line · commit · date · still in the newest commit". Empty for
    a finding in one place: its file, line and commit are already in the evidence."""
    stored = places(evidence)
    if len(stored) < 2:
        return []
    lines = []
    for p in stored:
        bits = [f"{p['file']}:{p.get('line')}" if p.get("line") else str(p["file"])]
        if p.get("commit"):
            bits.append(f"commit {p['commit']}")
        if p.get("date"):
            bits.append(str(p["date"])[:10])
        state = p.get("in_newest_commit")
        if state is not None:
            bits.append("still in the newest commit" if state else "only in the history")
        lines.append(" · ".join(bits))
    left = places_count(evidence) - len(stored)
    if left > 0:
        lines.append(f"{left} more place{'s' if left != 1 else ''} not listed")
    return lines
