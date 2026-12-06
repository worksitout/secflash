"""Look-alike package names: is a name one typo away from one of the most-downloaded names on its
registry (popular_npm.txt and popular_pypi.txt beside this file, written by
scripts/popular_packages.py), without being one of them itself? A typo here is a separator swap
or a missing separator (- _ .), or an edit distance of 1 (names of 4 to 7 characters) or 2
(8 or more): a dropped, added or changed letter, or two letters swapped. Names under 4 characters
are compared by separators only: almost every short name is one letter from another.
Uses: worker.jobs.threats.inventory (norm_name). Used by: worker.jobs.installs.verdict,
app.mcptools.install_checks, scripts/install_measure.py, tests/test_install_checks.py.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from worker.jobs.threats.inventory import norm_name

HERE = Path(__file__).resolve().parent
FILES = {"npm": "popular_npm.txt", "PyPI": "popular_pypi.txt"}
MIN_LEN = 4  # shorter names are compared by separators only
LONG = 8  # from this length two edits count as a look-alike
_SEPARATORS = re.compile(r"[-_.]+")


def key(ecosystem: str, name: str) -> str:
    """The form names compare in (lower case; PyPI's - _ . as one)."""
    return norm_name(ecosystem, name).lower()


def squash(name: str) -> str:
    """The name without separators: lodash.merge, lodash_merge and lodashmerge are one."""
    return _SEPARATORS.sub("", name)


@dataclass
class Popular:
    """One registry's popular names, most-downloaded first, indexed for the matcher."""

    ecosystem: str
    names: list[str]
    rank: dict[str, int] = field(default_factory=dict)
    by_len: dict[int, list[str]] = field(default_factory=dict)
    squashed: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for i, raw in enumerate(self.names):
            k = key(self.ecosystem, raw)
            if k in self.rank:
                continue
            self.rank[k] = i
            self.by_len.setdefault(len(k), []).append(k)
            self.squashed.setdefault(squash(k), k)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and key(self.ecosystem, name) in self.rank


def read_list(lines: Iterable[str]) -> list[str]:
    return [s for line in lines if (s := line.strip()) and not s.startswith("#")]


@cache
def popular(ecosystem: str) -> Popular:
    """The shipped list for npm or PyPI; empty for other registries or a missing file."""
    name = FILES.get(ecosystem)
    path = HERE / name if name else None
    if path is None or not path.is_file():
        return Popular(ecosystem, [])
    return Popular(ecosystem, read_list(path.read_text(encoding="utf-8").splitlines()))


def within(a: str, b: str, limit: int) -> bool:
    """Whether a and b are at most `limit` edits apart (insert, delete, change, or two
    neighbouring letters swapped), counted only in a band around the diagonal and given up as
    soon as a whole row is over the limit."""
    if abs(len(a) - len(b)) > limit:
        return False
    far = limit + 1
    prev2: list[int] = []
    prev = [j if j <= limit else far for j in range(len(b) + 1)]
    for i in range(1, len(a) + 1):
        row = [far] * (len(b) + 1)
        row[0] = i if i <= limit else far
        lo, hi = max(1, i - limit), min(len(b), i + limit)
        for j in range(lo, hi + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            best = min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                best = min(best, prev2[j - 2] + 1)
            row[j] = min(best, far)
        if min(row) > limit:
            return False
        prev2, prev = prev, row
    return prev[len(b)] <= limit


def lookalike(ecosystem: str, name: str, names: Popular | None = None) -> str | None:
    """The popular name this one looks like, the most-downloaded when several fit; None when it
    looks like none or is popular itself."""
    found = names if names is not None else popular(ecosystem)
    k = key(ecosystem, name)
    if not found.rank or k in found.rank:
        return None
    hits: list[str] = []
    twin = found.squashed.get(squash(k))
    if twin is not None and twin != k:
        hits.append(twin)
    if len(k) >= MIN_LEN:
        limit = 2 if len(k) >= LONG else 1
        for size in range(len(k) - limit, len(k) + limit + 1):
            for other in found.by_len.get(size, ()):
                # A popular name shorter than MIN_LEN is matched by separators only, both ways.
                if len(other) >= MIN_LEN and within(k, other, limit):
                    hits.append(other)
    return min(hits, key=found.rank.__getitem__) if hits else None
