"""Shapes of the Inventory API: a page of packages with their threats, and the short lists of an app
(tech stack, domains, API endpoints, third parties), each row with how we know, and the
visitor data map (senders, companies, one flow per kind of data).

Uses: pydantic. Used by: app.routes.inventory.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

from app.schemas.inventory_extras import PackageHealthOut


class PackageThreat(BaseModel):
    ref: str
    code: str
    severity: str
    exploited: bool
    # affects or may_affect.
    state: str
    # Empty: no fixed version known.
    fixed_version: str
    link: str


class PackageOut(BaseModel):
    ecosystem: str
    name: str
    version: str
    # Empty: no answer from a registry (private, or not npm or PyPI).
    latest: str
    outdated: bool
    # shipped, dev or server.
    exposure: str
    # None: the lockfile doesn't tell.
    direct: bool | None
    # Empty: not known (the lockfile names none and no registry answered).
    licence: str
    # True: the lockfile names none, so this is what npm or PyPI lists for the newest version.
    licence_from_registry: bool = False
    # code, site or both; empty for a server.
    found_in: list[str]
    threats: list[PackageThreat]
    # OpenSSF Scorecard's answer for the package's repo; None while the lookup is off or hasn't
    # answered (app.services.package_health).
    health: PackageHealthOut | None = None


class PackageCounts(BaseModel):
    all: int
    threat: int
    outdated: int
    dev: int
    # Scorecard score under 4 (only while the package health lookup is on).
    low_health: int = 0


class DeclaredPackage(BaseModel):
    name: str
    # The version range as written in the folder's package.json.
    wanted: str
    dev: bool = False


class NotReadFolder(BaseModel):
    """A folder with a package.json but no lockfile: its packages weren't read."""

    folder: str
    packages: list[DeclaredPackage]
    # The true count; packages holds at most 100.
    packages_total: int = 0


class PackagePage(BaseModel):
    items: list[PackageOut]
    # Rows that fit the search and the filter.
    total: int
    # Rows that fit the search, per filter.
    counts: PackageCounts
    # False until the newest-version check has an answer for one of these packages.
    latest_ready: bool
    # Whether a code scan left an SBOM of the linked repo.
    code_scanned: bool
    # Folders the newest code scan found without a lockfile, with the packages they declare.
    # Not in the list above and not checked for threats: a range isn't a version.
    not_read: list[NotReadFolder] = []
    # The package health lookup is on and has answered for one of these packages.
    health_ready: bool = False
    # When it last looked up scores (ISO time), empty when never.
    health_at: str = ""


class StackRow(BaseModel):
    what: str
    found: str
    how: str


class DomainRow(BaseModel):
    address: str
    state: str
    # Empty: not read for this host.
    certificate: str
    # The end of the host's CNAME chain, else its first address. Empty: DNS wasn't read.
    points_at: str
    # The proxy, firewall or platform in front, when a check read one.
    through: str
    how: str
    # The SF code of the problem on this host, if any.
    code: str
    # When SecFlash first saw the name (app.services.domain_names). None: not on a list yet.
    first_seen: datetime | None = None
    # It appeared after the domain's first list, within the last 30 days.
    new: bool = False


class EndpointRow(BaseModel):
    method: str
    path: str
    access: str
    found_in: str


class ThirdPartyRow(BaseModel):
    service: str
    what: str
    where: str
    note: str
    how: str
    # The kinds of data it gets, from the data map. Empty: no map yet.
    data: str = ""


class VisitBlock(BaseModel):
    """The site's firewall stopped the newest page visit: what the lists show is the last visit
    that got through (last_good_at), or nothing when none ever did."""

    vendor: str  # "Vercel", "Cloudflare"... or "" when the block names no vendor
    kind: str  # challenge, deny or rate_limit
    evidence: str
    at: datetime | None = None
    last_good_at: datetime | None = None
    text: str  # "Couldn't check: Vercel's firewall blocked the visit."
    fix: str
    settings: str  # the app's request header setting


class InventoryLists(BaseModel):
    # How many packages Dependencies lists.
    dependencies: int
    stack: list[StackRow]
    domains: list[DomainRow]
    endpoints: list[EndpointRow]
    third_parties: list[ThirdPartyRow]
    # Set when the newest page visit was blocked: endpoints and third parties are older or empty.
    visit_block: VisitBlock | None = None
    # Routes the code declares plus routes only the OpenAPI file lists (0: no Noir read yet).
    routes: int = 0
    # AI SDKs, models, frameworks, agent tools and MCP servers the code scan found.
    ai: int = 0


Phase = Literal["before", "after_no", "after_yes"]


class DataMapConsent(BaseModel):
    # "found" or "none": no consent banner was found, so nothing was clicked.
    banner: str
    # How the buttons were found: "selector" (set in App settings), "tool" or "words".
    how: str = ""
    tool: str = ""
    said_no: bool = False
    said_yes: bool = False
    pages: list[str] = []
    # The consent visits broke off with this.
    error: str = ""


class DataMapSender(BaseModel):
    id: str
    # Empty for the app's own code.
    name: str
    script: str
    own: bool
    unknown: bool
    # Who loaded it, outermost first.
    via: list[str] = []


class DataMapDestination(BaseModel):
    id: str
    # The tool or company; the address itself when no list knows it (unknown).
    name: str
    company: str
    category: str
    hosts: list[str]
    country: str | None = None
    in_eu: bool | None = None
    unknown: bool
    # Google's consent state per phase, as its requests carried it.
    google_consent: dict[str, dict[str, str]] = {}


class DataMapIssue(BaseModel):
    id: int
    check_id: str
    code: str
    status: str


class DataMapFlow(BaseModel):
    # page, visitor or user: the map's first column.
    source: str
    sender: str
    destination: str
    kind: str
    hashed: bool
    # plain, url_encoded, base64, sha256, sha1, md5 or hashed; empty when it has none.
    form: str
    # proven (a known value was found in a request) or seen (observed and decoded).
    proof: Literal["proven", "seen"]
    # The tool's field, a cookie's name, or address, referer, body.
    where: list[str]
    phases: list[Phase]
    pages: list[str]
    page_count: int
    requests: int
    issues: list[DataMapIssue]
    needs_look: bool


class DataMap(BaseModel):
    # False: no page visit has built a map yet.
    visited: bool
    checked_at: datetime | None = None
    pages: int = 0
    consent: DataMapConsent | None = None
    # The kinds of known values looked for (the test account's email).
    searched: list[str] = []
    # Requests over the per-page cap, not examined.
    skipped: int = 0
    senders: list[DataMapSender] = []
    destinations: list[DataMapDestination] = []
    flows: list[DataMapFlow] = []
    # Set when the newest page visit was blocked: the map is the last good visit's, or empty.
    blocked: VisitBlock | None = None
