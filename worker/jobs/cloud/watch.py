"""The hosting settings a check keeps an eye on between two checks: firewall rules, which firewalls
a machine has, and a few switches per provider. A provider notes each one it read under a stable
key; changes() compares two checks' notes. Only a key both checks have, with a different value, is
a change: a part that couldn't be read notes nothing, so a failed or skipped read is never a
change, and neither is something seen for the first time. Pure: no network, no database.

Uses: the standard library. Used by: worker.jobs.cloud (the providers, changes).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

INFO = "info"
NOTABLE = "medium"  # the feed's severity for a change worth an alert
MAX_VALUE = 2000
MAX_CHANGES = 30  # rows one check may write for one provider
NONE = "none"


@dataclass(frozen=True)
class Change:
    severity: str
    title: str
    old: str
    new: str


def lines(values: Iterable[str]) -> str:
    """Several values as one text, one per line, in a stable order."""
    return "\n".join(sorted(set(values)))[:MAX_VALUE] or NONE


def switch(on: Any) -> str:
    return "on" if on else "off"


class Watch:
    """What one check saw of the watched settings."""

    def __init__(self) -> None:
        self._seen: dict[str, dict[str, Any]] = {}

    def note(self, key: str, title: str, value: str, *, notable: bool = False) -> None:
        self._seen[key] = {"title": title, "value": value, "notable": notable}

    def as_data(self) -> dict[str, dict[str, Any]]:
        return self._seen


def changes(before: Any, after: dict[str, dict[str, Any]]) -> list[Change]:
    """What differs between two checks' notes. `before` is None (or not a dict) for the first
    check that kept notes: that one is the baseline."""
    if not isinstance(before, dict):
        return []
    out: list[Change] = []
    for key, now in after.items():
        was = before.get(key)
        if not isinstance(was, dict) or was.get("value") == now["value"]:
            continue
        severity = NOTABLE if now["notable"] else INFO
        out.append(Change(severity, now["title"], str(was.get("value", "")), now["value"]))
    # Notable ones first, so the cap never drops what an alert is about.
    return sorted(out, key=lambda c: c.severity != NOTABLE)[:MAX_CHANGES]
