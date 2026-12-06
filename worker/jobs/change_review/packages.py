"""What a change did to the repo's packages, from the SBOM of the base and of the head: packages
added, removed, and moved to another version, with a mark when the first number of the version
went up (a major jump, where breaking changes land). Names and versions only.

Uses: worker.jobs.threats.inventory (Item, norm_name). Used by: worker.jobs.change_review.steps.
"""

import re
from dataclasses import dataclass, field
from typing import Any

from worker.jobs.threats.inventory import DEV, Item, Key, norm_name

MAX_LISTED = 100  # per list; the totals are kept
_MAJOR = re.compile(r"^v?(\d+)")


@dataclass
class PackageDiff:
    added: list[dict[str, Any]] = field(default_factory=list)
    removed: list[dict[str, Any]] = field(default_factory=list)
    changed: list[dict[str, Any]] = field(default_factory=list)
    # (ecosystem, normalised name, version) of every package that is new or at a new version.
    new_keys: set[Key] = field(default_factory=set)

    def stored(self) -> dict[str, Any]:
        return {
            "added": self.added[:MAX_LISTED],
            "removed": self.removed[:MAX_LISTED],
            "changed": self.changed[:MAX_LISTED],
            "totals": {
                "added": len(self.added),
                "removed": len(self.removed),
                "changed": len(self.changed),
                "major": sum(1 for c in self.changed if c["major"]),
            },
        }


def major(version: str) -> int | None:
    m = _MAJOR.match(version.strip())
    return int(m.group(1)) if m else None


def _order(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", version)[:6])


def _by_package(items: list[Item]) -> dict[tuple[str, str], dict[str, Item]]:
    out: dict[tuple[str, str], dict[str, Item]] = {}
    for item in items:
        out.setdefault((item.ecosystem, norm_name(item.ecosystem, item.name)), {})[item.version] = (
            item
        )
    return out


def _entry(item: Item) -> dict[str, Any]:
    return {
        "ecosystem": item.ecosystem,
        "name": item.name,
        "version": item.version,
        "dev": item.exposure == DEV,
    }


def diff(old: list[Item], new: list[Item]) -> PackageDiff:
    """A lockfile can hold several versions of one package, so versions compare as sets: a
    package with no version before is added, one with none left is removed, and each version
    that is new for a package already there counts as a change from the version it replaced
    (the highest one that left, else the highest one before)."""
    before, after = _by_package(old), _by_package(new)
    out = PackageDiff()
    for key in sorted(before.keys() | after.keys()):
        was, now = before.get(key, {}), after.get(key, {})
        if not now:
            out.removed += [_entry(was[v]) for v in sorted(was, key=_order)]
            continue
        for version in sorted(now.keys() - was.keys(), key=_order):
            item = now[version]
            out.new_keys.add((key[0], key[1], version))
            if not was:
                out.added.append(_entry(item))
                continue
            left = was.keys() - now.keys() or was.keys()
            old_version = max(left, key=_order)
            a, b = major(old_version), major(version)
            out.changed.append(
                {
                    **_entry(item),
                    "was": old_version,
                    "major": a is not None and b is not None and b > a,
                }
            )
    return out
