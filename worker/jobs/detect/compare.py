"""Compares one look of the host watch (host-audit's watch or events answer) with the baseline the
last look left, and returns what is new or different, the baseline to keep, and the parts that
couldn't be read. Pure: no network, no database.

- A part seen for the first time is its baseline and makes nothing, so the first look is quiet.
- A part that wasn't read keeps its old baseline, so a failed read is never a change.
- Something that went away makes nothing: the baseline just moves on.
- A listening port that comes back within REMEMBER isn't new (a restart during a look). The
  rules of the events look say how long theirs are remembered (worker.jobs.detect.signals).
- A part that says it is still learning moves its baseline and makes nothing.
- A reading in another shape (host-audit's VERSION moved) starts every baseline again.

Uses: worker.jobs.detect.signals (remember). Used by: worker.jobs.detect (rules, run).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from worker.jobs.detect.signals import SIGNALS

# How long a part remembers an item that went away. Only where items flap by nature.
REMEMBER = {
    "ports": timedelta(days=7),
    **{part: s.remember for part, s in SIGNALS.items() if s.remember is not None},
}
MAX_WHY = 200


@dataclass(frozen=True)
class Seen:
    """One item that is new (old is None) or has another value than at the last look."""

    part: str
    item: str
    old: Any
    new: Any


def _gone(
    name: str, before: dict[str, Any], items: dict[str, Any], now: datetime
) -> dict[str, str]:
    keep = REMEMBER.get(name)
    if keep is None:
        return {}
    still = {
        key: at
        for key, at in before.get("gone", {}).items()
        if key not in items and now - datetime.fromisoformat(at) < keep
    }
    left = {key: now.isoformat() for key in before["items"] if key not in items}
    return {**still, **left}


def _changes(name: str, before: dict[str, Any], items: dict[str, Any]) -> list[Seen]:
    known, gone = before["items"], before.get("gone", {})
    out: list[Seen] = []
    for key, value in items.items():
        if key in known:
            if known[key] != value:
                out.append(Seen(name, key, known[key], value))
        elif key not in gone:
            out.append(Seen(name, key, None, value))
    return out


def compare(
    state: dict[str, Any], reading: dict[str, Any], now: datetime
) -> tuple[list[Seen], dict[str, Any], list[dict[str, str]]]:
    """(what changed, the new baseline, the parts that couldn't be read)."""
    version = reading.get("version")
    old = state.get("parts", {}) if state.get("version") == version else {}
    parts: dict[str, Any] = dict(old)
    seen: list[Seen] = []
    unread: list[dict[str, str]] = []
    for name, part in (reading.get("parts") or {}).items():
        if not isinstance(part, dict) or not part.get("ok"):
            why = str(part.get("why", "")) if isinstance(part, dict) else ""
            unread.append({"part": name, "why": why[:MAX_WHY]})
            continue
        items = dict(part.get("items") or {})
        before = old.get(name)
        if before is None:
            parts[name] = {"items": items, "gone": {}}
            continue
        if not part.get("learning"):
            seen += _changes(name, before, items)
        parts[name] = {"items": items, "gone": _gone(name, before, items, now)}
    return seen, {"version": version, "parts": parts}, unread
