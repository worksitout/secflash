"""What npm and PyPI list for one package name, read from the registries' own public JSON with the
name (and the version asked about) in the address and nothing else: whether it exists, when it
was first published, when this version was, how many releases it has, its weekly downloads (npm
only: PyPI publishes no download numbers, so age and release count stand in) and, on npm, the
install scripts this version runs (preinstall, install, postinstall, or node-gyp's implicit one).
npm answers: the version's manifest (registry.npmjs.org/<name>/<version or latest>), the
package's document for the dates (read as a byte stream up to MAX_DOC and only its "time" object
parsed: the biggest documents, such as next's 30 MB, leave the dates unknown), and
api.npmjs.org's weekly count. PyPI: pypi.org/pypi/<name>/json (or the version's own document
when that is too big). A registry that doesn't answer leaves the facts unknown with a reason.
Uses: httpx, worker.jobs.installs.names. Used by: app.mcptools.install_checks,
worker.jobs.installs.verdict (the Facts shape), scripts/install_measure.py, tests.
"""

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx

from worker.jobs.installs import names

NPM_REGISTRY = "https://registry.npmjs.org"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week/{name}"
PYPI_URL = "https://pypi.org/pypi/{name}/json"
PYPI_VERSION_URL = "https://pypi.org/pypi/{name}/{version}/json"
HEADERS = {"User-Agent": "SecFlash (self-hosted)", "Accept": "application/json"}
MAX_DOC = 12_000_000  # bytes of a package document read for its dates
MAX_MANIFEST = 2_000_000
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
REGISTRIES = {"npm": "npm", "PyPI": "PyPI"}
# The time object of an npm document: version (or created/modified) to an ISO date, flat.
_TIME = re.compile(rb'"time"\s*:\s*\{([^{}]*)\}')


class TooBig(Exception):
    """The answer was longer than the cap."""


@dataclass
class Facts:
    """What a registry lists for one name. None: not known (see problem)."""

    registry: str
    name: str
    exists: bool | None = None
    version: str | None = None  # the exact version checked (the newest when none was given)
    version_given: bool = False
    version_exists: bool | None = None
    first_published: datetime | None = None
    version_published: datetime | None = None
    releases: int | None = None
    weekly_downloads: int | None = None
    install_scripts: list[str] = field(default_factory=list)
    removed_as_malicious: bool = False  # npm's "security holding package" in its place
    popular: bool = False  # on the shipped popular-names list
    lookalike_of: str | None = None
    problem: str = ""  # why a fact is unknown, one plain sentence

    def public(self, now: datetime) -> dict[str, Any]:
        def day(d: datetime | None) -> str | None:
            return d.date().isoformat() if d else None

        def age(d: datetime | None) -> int | None:
            return max(0, (now - d).days) if d else None

        return {
            "registry": self.registry,
            "exists": self.exists,
            "version_exists": self.version_exists,
            "first_published": day(self.first_published),
            "age_days": age(self.first_published),
            "version_published": day(self.version_published),
            "version_age_days": age(self.version_published),
            "releases": self.releases,
            "weekly_downloads": self.weekly_downloads,
            "install_scripts": self.install_scripts,
            "popular": self.popular,
            "lookalike_of": self.lookalike_of,
            **({"problem": self.problem} if self.problem else {}),
        }


def supported(ecosystem: str) -> bool:
    return ecosystem in REGISTRIES


def _when(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        d = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return d if d.tzinfo else None


def _get(client: httpx.Client, url: str, cap: int) -> tuple[int, bytes]:
    """(status, body) of a GET, the body read up to cap bytes (TooBig past it)."""
    with client.stream("GET", url, headers=HEADERS) as r:
        if r.status_code != 200:
            return r.status_code, b""
        raw = bytearray()
        for chunk in r.iter_bytes():
            raw += chunk
            if len(raw) > cap:
                raise TooBig(url)
        return 200, bytes(raw)


def _json(raw: bytes) -> dict[str, Any] | None:
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def gather(client: httpx.Client, ecosystem: str, name: str, version: str | None) -> Facts:
    """The facts for one name (and version) from its registry, plus the look-alike check."""
    facts = Facts(ecosystem, name, version=version, version_given=version is not None)
    found = names.popular(ecosystem)
    facts.popular = name in found
    facts.lookalike_of = names.lookalike(ecosystem, name, found)
    try:
        if ecosystem == "npm":
            _npm(client, facts)
        elif ecosystem == "PyPI":
            _pypi(client, facts)
    except httpx.HTTPError as exc:
        facts.problem = f"{ecosystem} didn't answer ({type(exc).__name__})."
    except TooBig:
        facts.problem = f"{ecosystem}'s answer was too long to read."
    return facts


def _npm_path(name: str) -> str:
    return quote(name, safe="@")  # @scope/name → @scope%2Fname, as the registry wants it


def _npm(client: httpx.Client, facts: Facts) -> None:
    path = _npm_path(facts.name)
    try:
        status, raw = _get(
            client, f"{NPM_REGISTRY}/{path}/{quote(facts.version or 'latest')}", MAX_MANIFEST
        )
    except TooBig:
        status, raw = 0, b""
    if status == 404 and facts.version:
        latest_status, _ = _get(client, f"{NPM_REGISTRY}/{path}/latest", MAX_MANIFEST)
        if latest_status == 200:
            facts.exists, facts.version_exists = True, False
            _npm_dates(client, facts, path)
            _npm_downloads(client, facts)
            return
        status = latest_status
    if status == 404:
        facts.exists = False
        return
    if status != 200:
        facts.problem = _status_problem("npm", status)
        return
    manifest = _json(raw) or {}
    facts.exists, facts.version_exists = True, True
    got = manifest.get("version")
    if isinstance(got, str) and got:
        facts.version = got
    scripts = manifest.get("scripts")
    listed = scripts if isinstance(scripts, dict) else {}
    facts.install_scripts = [s for s in INSTALL_SCRIPTS if s in listed]
    if manifest.get("gypfile") and "install" not in listed:
        facts.install_scripts.append("install (node-gyp build)")
    description = str(manifest.get("description") or "").lower()
    facts.removed_as_malicious = str(facts.version or "").endswith("-security") and (
        "security holding package" in description
    )
    _npm_dates(client, facts, path)
    _npm_downloads(client, facts)


def _npm_dates(client: httpx.Client, facts: Facts, path: str) -> None:
    try:
        status, raw = _get(client, f"{NPM_REGISTRY}/{path}", MAX_DOC)
    except TooBig:
        facts.problem = "npm's record of this package is too long to read its dates."
        return
    if status != 200:
        facts.problem = _status_problem("npm", status)
        return
    times: dict[str, Any] = {}
    for m in _TIME.finditer(raw):  # the top-level one comes after every version's manifest
        found = _json(b"{" + m.group(1) + b"}")
        if found is not None and "created" in found:
            times = found
    facts.first_published = _when(times.get("created"))
    if facts.version:
        facts.version_published = _when(times.get(facts.version))
    facts.releases = len([k for k in times if k not in ("created", "modified", "unpublished")])


def _npm_downloads(client: httpx.Client, facts: Facts) -> None:
    try:
        status, raw = _get(client, NPM_DOWNLOADS.format(name=quote(facts.name, safe="@/")), 100_000)
    except (TooBig, httpx.HTTPError):
        return
    doc = _json(raw) if status == 200 else None
    count = doc.get("downloads") if doc else None
    if isinstance(count, int):
        facts.weekly_downloads = count
    elif status == 404 and facts.exists:
        facts.weekly_downloads = 0  # npm counts nothing yet for a package this new


def _status_problem(registry: str, status: int) -> str:
    if status == 429:
        return f"{registry} asked SecFlash to slow down, so some facts are unknown."
    return f"{registry} answered HTTP {status}, so some facts are unknown."


def _files_date(files: object) -> datetime | None:
    dates = [
        d
        for f in (files if isinstance(files, list) else [])
        if isinstance(f, dict) and (d := _when(f.get("upload_time_iso_8601")))
    ]
    return min(dates) if dates else None


def _same_version(a: str, b: str) -> bool:
    def norm(v: str) -> str:
        v = v.strip().lower().removeprefix("v")
        while v.endswith(".0") and v.count(".") > 0:
            v = v[:-2]
        return v

    return norm(a) == norm(b)


def _pypi(client: httpx.Client, facts: Facts) -> None:
    pname = quote(names.key("PyPI", facts.name), safe="")
    try:
        status, raw = _get(client, PYPI_URL.format(name=pname), MAX_DOC)
    except TooBig:
        _pypi_version_only(client, facts, pname)
        return
    if status == 404:
        facts.exists = False
        return
    if status != 200:
        facts.problem = _status_problem("PyPI", status)
        return
    doc = _json(raw) or {}
    facts.exists = True
    found_info, found_releases = doc.get("info"), doc.get("releases")
    info: dict[str, Any] = found_info if isinstance(found_info, dict) else {}
    releases: dict[str, Any] = found_releases if isinstance(found_releases, dict) else {}
    dated = {v: d for v, files in releases.items() if (d := _files_date(files))}
    facts.releases = len(dated)
    facts.first_published = min(dated.values()) if dated else None
    if facts.version is None:
        newest = info.get("version")
        facts.version = newest if isinstance(newest, str) and newest else None
    want = facts.version
    if want is None:
        return
    match = next((v for v in releases if _same_version(v, want)), None)
    facts.version_exists = match is not None
    if match is not None:
        facts.version = match
        facts.version_published = dated.get(match)


def _pypi_version_only(client: httpx.Client, facts: Facts, pname: str) -> None:
    """For a package whose whole record is too long: the version's own document only."""
    facts.exists = True
    facts.problem = "PyPI's record of this package is too long to read its first date."
    if not facts.version:
        return
    status, raw = _get(
        client, PYPI_VERSION_URL.format(name=pname, version=quote(facts.version)), MAX_MANIFEST
    )
    doc = _json(raw) if status == 200 else None
    facts.version_exists = doc is not None
    if doc is not None:
        facts.version_published = _files_date(doc.get("urls"))
