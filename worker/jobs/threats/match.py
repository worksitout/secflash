"""Compares advisories with the inventory here on the box; only a name match asks OSV about that one
package and version, so the whole stack never leaves the server. Writes threats and matches: Affects
you (OSV lists your version), May affect you (version unknown). Serious ones with no match are kept
for Watching. Re-reading an advisory updates it and drops versions it no longer covers. Records of
one hole (a shared CVE) merge into one threat: the worst severity, the best title, every package.
Uses: httpx, app.models, app.services.threats, worker.jobs.threats. Used by: threats (intel, run).
"""

import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from functools import cmp_to_key
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import InventoryItem, Threat, ThreatMatch
from app.services.threats import AFFECTS, MAY_AFFECT, OPEN
from worker.jobs.code_deps_rows import is_placeholder
from worker.jobs.security.retire import version_lt
from worker.jobs.threats import osv
from worker.jobs.threats.inventory import APP_SBOM, MAX_NAME, MAX_VERSION, OS, norm_name
from worker.jobs.threats.osv import Advisory

MAX_PACKAGES = 100  # kept per threat, to compare with packages added later
MIN_PRODUCT = 3
SHORT_TITLE = 120  # OSV asks summaries to stay under this; a line of details often runs longer
SEVERITY_ORDER = ("unknown", "low", "medium", "high", "critical")
KIND_ORDER = ("product", "package", "malicious")  # each says more than the one before
_NOT_ALNUM = re.compile(r"[^a-z0-9]")


@dataclass(frozen=True)
class Row:
    source_type: str
    source_id: int
    ecosystem: str
    name: str
    version: str
    exposure: str


@dataclass(frozen=True)
class Hit:
    row: Row
    state: str
    fixed_version: str = ""


def product_key(text: str) -> str:
    """A name to compare a product with: "Next.js" and "next-js" and "NextJS" are one."""
    return _NOT_ALNUM.sub("", text.lower())


class Stack:
    """The inventory in memory, by package name and by product name."""

    def __init__(self, rows: Iterable[Row]) -> None:
        self.by_name: dict[tuple[str, str], list[Row]] = defaultdict(list)
        self.by_product: dict[str, list[Row]] = defaultdict(list)
        self.ecosystems: set[str] = set()
        for row in rows:
            if row.ecosystem != OS:
                self.ecosystems.add(row.ecosystem)
                self.by_name[(row.ecosystem, norm_name(row.ecosystem, row.name))].append(row)
            if row.source_type == APP_SBOM:
                # A library from the repo's lockfile (npm, PyPI, crates...) is matched by its
                # package name only. A product name shares words with them ("windows" crate vs
                # Microsoft Windows, "brotli" vs Google Brotli) and says nothing about which.
                continue
            short = re.split(r"[/:]", row.name)[-1]
            self.by_product[product_key(short)].append(row)

    @classmethod
    def load(cls, db: Session) -> "Stack":
        items = db.scalars(select(InventoryItem))
        return cls(
            Row(i.source_type, i.source_id, i.ecosystem, i.name, i.version, i.exposure)
            for i in items
        )

    def buckets(self) -> list[str]:
        """OSV's folders to read: "Debian:12" lives in "Debian". Language ecosystems change far
        less than the distros, so they go first when time is short."""
        names = {e.split(":")[0] for e in self.ecosystems}
        return sorted(names, key=lambda b: (b in ("Debian", "Ubuntu"), b))

    def named(self, ecosystem: str, name: str) -> list[Row]:
        return self.by_name.get((ecosystem, norm_name(ecosystem, name)), [])

    def product(self, name: str) -> list[Row]:
        key = product_key(name)
        for candidate in (key, key.removesuffix("js")):
            if len(candidate) >= MIN_PRODUCT and candidate in self.by_product:
                return self.by_product[candidate]
        return []


def pick_fixed(version: str, fixed: list[str]) -> str:
    """The nearest fixed version above yours (an advisory can list one per release line)."""
    if not fixed:
        return ""

    def compare(a: str, b: str) -> int:
        return -1 if version_lt(a, b) else 1 if version_lt(b, a) else 0

    above = [f for f in fixed if not version or version_lt(version, f)]
    return min(above or fixed, key=cmp_to_key(compare))[:MAX_VERSION]


def _when(raw: str) -> datetime | None:
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")[:26] + "+00:00") if raw else None
    except ValueError:
        return None


def _key(row: Row | ThreatMatch) -> tuple[str, int, str, str, str]:
    return (row.source_type, row.source_id, row.ecosystem, row.name, row.version)


def _listed(ecosystem: str, name: str) -> tuple[str, str]:
    return (ecosystem, norm_name(ecosystem, name))


def _package(match: ThreatMatch) -> tuple[str, str]:
    return _listed(match.ecosystem, match.name)


def _worst[T](order: tuple[T, ...], *values: T) -> T:
    return max(values, key=lambda v: order.index(v) if v in order else -1)


def _title_rank(title: str, names: set[str]) -> int:
    """0 for a bare id (the record had no text), 1 for a long line, 2 for a real title."""
    if not title or title in names:
        return 0
    return 1 if len(title) > SHORT_TITLE else 2


def _better_title(new: str, old: str, names: set[str], own: bool) -> bool:
    """Whether a record's title replaces the threat's. Its own record may reword it (`own`);
    a sibling only replaces something worse."""
    new_rank, old_rank = _title_rank(new, names), _title_rank(old, names)
    return new_rank > old_rank or (own and new_rank == old_rank > 0)


def _merged_packages(stored: list[dict[str, Any]], adv: Advisory) -> list[dict[str, Any]]:
    """Every package the threat's records list, with every fixed version: one record's re-read
    must not take away what another one said."""
    packages: dict[tuple[str, str], dict[str, Any]] = {
        (p["ecosystem"], p["name"]): {**p, "fixed": list(p.get("fixed") or [])} for p in stored
    }
    for pkg in adv.packages:
        name = pkg.name[:MAX_NAME]
        row = packages.setdefault(
            (pkg.ecosystem, name), {"ecosystem": pkg.ecosystem, "name": name, "fixed": []}
        )
        row["fixed"] = list(dict.fromkeys([*row["fixed"], *pkg.fixed]))[:20]
    return list(packages.values())[:MAX_PACKAGES]


class Matcher:
    """One sync's matching: the alias index and each package version's answer live for the run."""

    def __init__(self, db: Session, stack: Stack, client: httpx.Client, now: datetime) -> None:
        self.db = db
        self.stack = stack
        self.client = client
        self.now = now
        self.asked: dict[tuple[str, str, str], set[str]] = {}
        self.index: dict[str, int] = {}
        rows = db.execute(select(Threat.id, Threat.ref, Threat.aliases, Threat.cves))
        for tid, ref, aliases, cves in rows:
            for name in (ref, *(aliases or []), *(cves or [])):
                self.index[name] = tid

    def find(self, names: Iterable[str]) -> Threat | None:
        for name in names:
            tid = self.index.get(name)
            if tid is not None:
                return self.db.get(Threat, tid)
        return None

    def _ask(self, row: Row) -> set[str]:
        key = (row.ecosystem, row.name, row.version)
        if key not in self.asked:
            self.asked[key] = osv.query(self.client, *key)
        return self.asked[key]

    def hits(self, adv: Advisory) -> list[Hit]:
        """What this advisory touches. OSV answers for the name it was asked with, so a row is
        asked about under the advisory's spelling of the package."""
        ids = {adv.id, *adv.aliases}
        out: list[Hit] = []
        for pkg in adv.packages:
            for row in self.stack.named(pkg.ecosystem, pkg.name):
                if not row.version:
                    out.append(Hit(row, MAY_AFFECT, pick_fixed("", pkg.fixed)))
                    continue
                if adv.kind == "malicious" and is_placeholder(row.ecosystem, row.version):
                    continue  # npm's empty placeholder for the removed name: not the malware
                spelled = Row(*_key(row)[:3], pkg.name, row.version, row.exposure)
                if ids & self._ask(spelled):
                    out.append(Hit(row, AFFECTS, pick_fixed(row.version, pkg.fixed)))
        return out

    def _serious(self, adv: Advisory) -> bool:
        """Watching: critical, in an ecosystem you use. A malicious package you don't have is
        none of your business: npm alone gets dozens a day."""
        here = any(p.ecosystem in self.stack.ecosystems for p in adv.packages)
        return adv.severity == "critical" and adv.kind != "malicious" and here

    def _remember(self, threat: Threat) -> None:
        for name in (threat.ref, *threat.aliases, *threat.cves):
            self.index[name] = threat.id

    def _upsert(self, adv: Advisory, threat: Threat | None, quiet: bool) -> Threat:
        if threat is None:
            threat = Threat(
                ref=adv.id[:128],
                aliases=[],
                cves=[],
                packages=[],
                kind=adv.kind,
                title=adv.title,
                severity=adv.severity,
                first_seen_at=self.now,
            )
            threat.alerted_at = self.now if quiet else None
            self.db.add(threat)
        names = {*threat.aliases, adv.id, *adv.aliases} - {threat.ref}
        if _better_title(adv.title, threat.title, {*names, threat.ref}, adv.id == threat.ref):
            threat.title = adv.title
        threat.aliases = sorted(names)
        threat.cves = sorted({*threat.cves, *adv.cves})
        threat.kind = _worst(KIND_ORDER, threat.kind, adv.kind)
        threat.severity = _worst(SEVERITY_ORDER, threat.severity, adv.severity)
        threat.serious = threat.serious or self._serious(adv)
        threat.packages = _merged_packages(threat.packages, adv)
        threat.published_at = _when(adv.published) or threat.published_at
        threat.modified_at = _when(adv.modified) or threat.modified_at
        self.db.flush()
        self._remember(threat)
        return threat

    def sync_matches(
        self, threat: Threat, hits: list[Hit], listed: set[tuple[str, str]] | None = None
    ) -> None:
        """Make the threat's open matches these hits. Closed matches keep their history unless
        the version is back. `listed` limits this to those (ecosystem, name) pairs: one record
        speaks only for the packages it lists, so a sibling's matches stay."""
        have = {
            _key(m): m
            for m in self.db.scalars(select(ThreatMatch).where(ThreatMatch.threat_id == threat.id))
        }
        wanted = {_key(h.row): h for h in hits}
        for key, match in have.items():
            spoken_for = listed is None or _package(match) in listed
            if key not in wanted and match.state in OPEN and spoken_for:
                self.db.delete(match)
        for key, hit in wanted.items():
            row = have.get(key)
            if row is None:
                row = ThreatMatch(
                    threat_id=threat.id,
                    source_type=hit.row.source_type,
                    source_id=hit.row.source_id,
                    ecosystem=hit.row.ecosystem,
                    name=hit.row.name,
                    version=hit.row.version,
                    first_seen_at=self.now,
                )
                self.db.add(row)
            row.state, row.fixed_at = hit.state, None
            row.exposure, row.fixed_version = hit.row.exposure, hit.fixed_version
        self.db.flush()

    def _withdraw(self, adv: Advisory, threat: Threat) -> None:
        """A withdrawn record takes the threat with it only when no other record reports it."""
        others = {threat.ref, *threat.aliases} - {adv.id, *adv.aliases}
        if not others:
            self.db.delete(threat)
            self.db.flush()
            self.index = {k: v for k, v in self.index.items() if v != threat.id}
            return
        names = {threat.ref, *threat.aliases} - {adv.id}
        if threat.ref == adv.id:  # only to a name no other threat has as its ref (it's unique)
            taken = set(self.db.scalars(select(Threat.ref).where(Threat.ref.in_(others))))
            threat.ref = min(others - taken, default=threat.ref)
        threat.aliases = sorted(names - {threat.ref})
        self.db.flush()
        self.index.pop(adv.id, None)
        self._remember(threat)

    def apply(self, adv: Advisory, *, quiet: bool = False) -> None:
        """Take in one advisory. Raises OsvError before anything is written, so a failed query
        leaves the advisory for the next run."""
        threat = self.find((adv.id, *adv.aliases))
        if adv.withdrawn:
            if threat is not None:
                self._withdraw(adv, threat)
            return
        hits = self.hits(adv)
        if not hits and threat is None and not self._serious(adv):
            return
        # A KEV product guess gives way to exact package data; after that, per package.
        guessed = threat is not None and threat.kind == "product"
        listed = None if guessed else {_listed(p.ecosystem, p.name) for p in adv.packages}
        self.sync_matches(self._upsert(adv, threat, quiet), hits, listed)
