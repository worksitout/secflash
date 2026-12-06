"""Shapes of the Threats API: one threat with what it touches and what to run, the same
grouped by package to update with each package's advisories as a paged list, and the summary
counts with each feed's health.

Uses: pydantic. Used by: app.routes.threats.
"""

from datetime import datetime

from pydantic import BaseModel


class ThreatMatchOut(BaseModel):
    source_type: str
    source_id: int
    source_name: str
    href: str
    ecosystem: str
    name: str
    version: str
    exposure: str
    state: str
    # Empty: no fixed version known.
    fixed_version: str
    # What to run or do about it.
    fix: str
    first_seen_at: datetime
    fixed_at: datetime | None


class ThreatOut(BaseModel):
    id: int
    ref: str
    code: str
    # What this kind of threat means, in plain words.
    why: str
    kind: str
    title: str
    # The title's first sentence when it fits whole, else empty: what a row shows.
    summary: str = ""
    # What kind of threat it is, in plain words ("Serious threat not on your stack").
    kind_title: str = ""
    # affects, may_affect, watching or fixed.
    state: str
    severity: str
    exploited: bool
    exploited_on: str | None
    epss_percent: float | None
    link: str
    cves: list[str]
    no_fix: bool
    # The oldest open match: how long you've been exposed.
    exposed_since: datetime | None
    first_seen_at: datetime
    fixed_at: datetime | None
    matches: list[ThreatMatchOut]


class ThreatList(BaseModel):
    # Every threat in the states asked for; items is one page of them, from offset.
    total: int
    offset: int = 0
    items: list[ThreatOut]


class ThreatWhere(BaseModel):
    source_type: str
    source_id: int
    source_name: str
    href: str
    version: str
    exposure: str


class ThreatPackageOut(BaseModel):
    """One package to act on, with every advisory about it counted."""

    ecosystem: str
    name: str
    # update (a fix exists, or a malicious package to remove), no_fix or fixed.
    view: str
    code: str
    # What kind of hole, in plain words ("Known hole in a server package").
    kind_title: str
    malicious: bool
    # The installed version; empty when the places it runs have different ones (see where).
    version: str
    # The version that closes the most advisories; empty: none has a fix yet.
    fixed_version: str
    advisories: int
    closes: int
    no_fix: int
    exploited: int
    may_affect: int
    severity: str
    severities: dict[str, int]
    epss_percent: float | None
    # What to run or do, one line; fixes has one per kind of place when they differ.
    fix: str
    fixes: list[str]
    where: list[ThreatWhere]
    exposed_since: datetime | None
    fixed_at: datetime | None


class ThreatPackagePage(BaseModel):
    view: str
    # Packages in this view, and the advisories they carry between them.
    total: int
    advisories: int
    limit: int
    offset: int
    items: list[ThreatPackageOut]


class ThreatAdvisoryOut(BaseModel):
    id: int
    ref: str
    link: str
    cves: list[str]
    kind: str
    state: str
    severity: str
    exploited: bool
    exploited_on: str | None
    epss_percent: float | None
    no_fix: bool
    fixed_version: str
    # The advisory's first sentence when it fits whole, else empty. text is all we keep of it.
    summary: str
    text: str
    exposed_since: datetime | None
    first_seen_at: datetime
    fixed_at: datetime | None


class ThreatAdvisoryPage(BaseModel):
    ecosystem: str
    name: str
    view: str
    total: int
    limit: int
    offset: int
    items: list[ThreatAdvisoryOut]


class ThreatPackageCounts(BaseModel):
    update: int = 0
    no_fix: int = 0
    fixed: int = 0
    # The advisories the packages to update carry.
    update_advisories: int = 0


class ThreatFeedOut(BaseModel):
    name: str
    label: str
    status: str
    error: str
    checked_at: datetime | None
    ok_at: datetime | None
    behind: bool


class ThreatSummary(BaseModel):
    affects: int
    may_affect: int
    watching: int
    fixed: int
    exploited: int
    no_fix: int
    # The open threats counted by package: what the Threats page lists.
    packages: ThreatPackageCounts = ThreatPackageCounts()
    # Nothing known means nothing can match.
    inventory_items: int
    # Turned off on the Schedules page: nothing is looking for new threats.
    sync_off: bool = False
    last_sync_at: datetime | None
    feeds: list[ThreatFeedOut]
