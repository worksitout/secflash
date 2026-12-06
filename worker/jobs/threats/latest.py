"""The newest-version check (job package_latest, light worker, no heavy tool), at most daily: asks
npm and PyPI for the newest version of each app package name and the licence they list for it, and
keeps the answer in package_latest for the Inventory page and the code scan's licence check. A
licence is kept per version, and only for the versions the apps use: the newest version's from
that answer, an older npm version's from the package's registry document (asked once per new
version; it lists every version). PyPI names the newest version's licence only, so an older
version's stays unknown. Every request is a plain GET with the package name in the address and
nothing else: no version, no app, no count. Oldest answers go first, so a long list takes a few
days to go round. A failed read keeps the last answer; a rate limit ends the run.
Uses: httpx, app.models, app.services.schedules, worker.queue, worker.jobs.threats.inventory,
worker.jobs.code_licenses (npm's licence field). Used by: worker.main, worker.light,
worker.jobs.code_scan (known_licences).
"""

import logging
import time
from collections.abc import Callable, Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from itertools import batched
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import delete, select, tuple_
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import InventoryItem, Job, PackageLatest
from app.services import schedules
from worker.jobs.code_licenses import npm_license
from worker.jobs.threats.inventory import APP_FRONTEND, APP_SBOM, MAX_VERSION, norm_name
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.latest")

KIND = "package_latest"
# The newest version's own entry: its version and licence in one answer.
NPM_URL = "https://registry.npmjs.org/{name}/latest"
# The package's whole registry document: an entry per version, each with its own licence.
NPM_DOC_URL = "https://registry.npmjs.org/{name}"
PYPI_URL = "https://pypi.org/pypi/{name}/json"
HEADERS = {"User-Agent": "SecFlash (self-hosted)", "Accept": "application/json"}
SOURCES = (APP_SBOM, APP_FRONTEND)
MAX_PER_RUN = 3000
THREADS = 3  # kept low: both registries are free public services
BATCH = 30
TIME_BUDGET = 100.0  # seconds; alerts wait behind this job on the light worker
MAX_BYTES = 8_000_000  # PyPI answers with every release: boto3's is 3.3 MB
FRESH = timedelta(hours=23)  # a little under a day, so the daily run never skips a row
MAX_LICENCE = 100  # a name or an SPDX expression; PyPI's field sometimes holds a whole text
PYPI_LICENCE = "License :: "


class RateLimited(RuntimeError):
    """The registry asked us to slow down."""


@dataclass(frozen=True)
class Found:
    """What a registry lists for a name: the newest version and the licence it names for that
    version. Both empty for a name it doesn't know; the licence alone when it names none.
    licences: the licence it lists for other versions that were asked about ("" for none)."""

    latest: str = ""
    licence: str = ""
    licences: dict[str, str] = field(default_factory=dict)


Answer = Found | None  # None: no answer


def _read(
    client: httpx.Client, url: str, too_big: dict[str, Any] | None = None
) -> Answer | dict[str, Any]:
    """The JSON document at url; Found() for a name the registry doesn't know, None for no
    answer, too_big for an answer over MAX_BYTES."""
    with client.stream("GET", url) as r:
        if r.status_code == 404:
            return Found()
        if r.status_code == 429:
            raise RateLimited(url)
        if r.status_code != 200:
            return None
        raw = bytearray()
        for chunk in r.iter_bytes():
            raw += chunk
            if len(raw) > MAX_BYTES:
                return too_big
    try:
        doc = httpx.Response(200, content=bytes(raw)).json()
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _short(value: object) -> str:
    """A licence name or expression; anything that isn't one short line is left out."""
    text = value.strip() if isinstance(value, str) else ""
    return text if len(text) <= MAX_LICENCE and "\n" not in text else ""


def _found(version: object, licence: str) -> Answer:
    if not isinstance(version, str) or not 0 < len(version.strip()) <= MAX_VERSION:
        return None
    return Found(version.strip(), _short(licence))


def npm_version_licences(
    client: httpx.Client, name: str, versions: Collection[str]
) -> dict[str, str] | None:
    """The licence npm lists for each of these versions, read from the package's registry
    document (the request holds the name only). "" for a version it names no licence for or
    doesn't list, and for a document too big to read: asked once, never guessed. None when
    there was no answer, so the versions are asked about again."""
    doc = _read(client, NPM_DOC_URL.format(name=quote(name, safe="")), too_big={})
    if doc is None:
        return None
    listed = doc.get("versions") if isinstance(doc, dict) else None
    entries = listed if isinstance(listed, dict) else {}
    return {
        v: _short(npm_license(entries[v])) if isinstance(entries.get(v), dict) else ""
        for v in versions
    }


def read_npm(client: httpx.Client, name: str, versions: Collection[str] = ()) -> Answer:
    """versions: the versions in use whose licence isn't stored yet."""
    doc = _read(client, NPM_URL.format(name=quote(name, safe="")))
    if not isinstance(doc, dict):
        return doc
    found = _found(doc.get("version"), npm_license(doc))
    older = sorted(set(versions) - {found.latest}) if found else []
    if found is None or not older:
        return found
    return replace(found, licences=npm_version_licences(client, name, older) or {})


def pypi_licence(info: dict[str, Any]) -> str:
    """The SPDX expression when the package gives one, else its licence field, else its licence
    classifiers. Several classifiers are joined with AND: the strictest one then counts."""
    stated = _short(info.get("license_expression")) or _short(info.get("license"))
    if stated:
        return stated
    found = info.get("classifiers")
    names = [
        c.rsplit(" :: ", 1)[-1]
        for c in (found if isinstance(found, list) else [])
        if isinstance(c, str) and c.startswith(PYPI_LICENCE) and c.count(" :: ") > 1
    ]
    return " AND ".join(dict.fromkeys(names))


def read_pypi(client: httpx.Client, name: str, versions: Collection[str] = ()) -> Answer:
    """PyPI's document names the licence of the newest version only: older ones stay unknown."""
    url = PYPI_URL.format(name=quote(norm_name("PyPI", name), safe=""))
    doc = _read(client, url)
    if not isinstance(doc, dict):
        return doc
    info = doc.get("info")
    return _found(info.get("version"), pypi_licence(info)) if isinstance(info, dict) else None


Reader = Callable[[httpx.Client, str, Collection[str]], Answer]
READERS: dict[str, Reader] = {"npm": read_npm, "PyPI": read_pypi}
Versions = dict[tuple[str, str], set[str]]


def due_names(db: Session, now: datetime) -> list[tuple[str, str]]:
    """(ecosystem, name) of app packages that have no fresh answer, oldest answer first."""
    used = (
        select(InventoryItem.ecosystem, InventoryItem.name)
        .where(InventoryItem.source_type.in_(SOURCES), InventoryItem.ecosystem.in_(tuple(READERS)))
        .distinct()
    )
    checked = dict(
        ((row[0], row[1]), row[2])
        for row in db.execute(
            select(PackageLatest.ecosystem, PackageLatest.name, PackageLatest.checked_at)
        )
    )
    due = [(row[0], row[1]) for row in db.execute(used)]
    due = [key for key in due if key not in checked or checked[key] <= now - FRESH]
    never = now - timedelta(days=36500)
    due.sort(key=lambda key: (checked.get(key, never), key))
    return due[:MAX_PER_RUN]


def used_versions(db: Session) -> Versions:
    """(ecosystem, name) to the versions of it the apps use."""
    out: Versions = {}
    found = select(InventoryItem.ecosystem, InventoryItem.name, InventoryItem.version).where(
        InventoryItem.source_type.in_(SOURCES), InventoryItem.ecosystem.in_(tuple(READERS))
    )
    for ecosystem, name, version in db.execute(found.distinct()):
        if version:
            out.setdefault((ecosystem, name), set()).add(version)
    return out


def answered_versions(db: Session) -> Versions:
    """(ecosystem, name) to the versions a licence answer is stored for, an empty one too."""
    rows = db.execute(select(PackageLatest.ecosystem, PackageLatest.name, PackageLatest.licences))
    return {(row[0], row[1]): set(row[2]) for row in rows if isinstance(row[2], dict)}


def _ask(
    client: httpx.Client, key: tuple[str, str], versions: Collection[str] = ()
) -> tuple[tuple[str, str], Answer]:
    try:
        return key, READERS[key[0]](client, key[1], versions)
    except httpx.HTTPError as exc:
        log.info("no answer for one package: %s", type(exc).__name__)
        return key, None


def _store(
    db: Session, key: tuple[str, str], found: Found, now: datetime, used: Collection[str] = ()
) -> None:
    """used: the versions of the package the apps use. Only their licences are kept."""
    row = db.get(PackageLatest, key) or PackageLatest(ecosystem=key[0], name=key[1])
    kept = {v: lic for v, lic in (row.licences or {}).items() if v in used}
    kept |= {v: lic for v, lic in found.licences.items() if v in used}
    if found.latest in used:
        kept[found.latest] = found.licence
    row.latest, row.license, row.licences, row.checked_at = found.latest, found.licence, kept, now
    db.add(row)


def known_licences(db: Session) -> dict[tuple[str, str], dict[str, str]]:
    """(ecosystem, name) to the licence a registry lists for each version in use: version to
    licence. A version with no answer, or one the registry names no licence for, isn't there."""
    rows = db.execute(select(PackageLatest.ecosystem, PackageLatest.name, PackageLatest.licences))
    out: dict[tuple[str, str], dict[str, str]] = {}
    for ecosystem, name, licences in rows:
        named = {v: lic for v, lic in (licences or {}).items() if lic}
        if named:
            out[(ecosystem, name)] = named
    return out


def _drop_unused(db: Session) -> None:
    used = select(InventoryItem.ecosystem, InventoryItem.name).where(
        InventoryItem.source_type.in_(SOURCES)
    )
    db.execute(
        delete(PackageLatest).where(
            tuple_(PackageLatest.ecosystem, PackageLatest.name).not_in(used)
        )
    )


def run_latest(db: Session, *, now: datetime | None = None) -> None:
    now = now or utcnow()
    deadline = time.monotonic() + TIME_BUDGET
    timeout = httpx.Timeout(15, connect=5)
    used, answered = used_versions(db), answered_versions(db)

    def ask(client: httpx.Client, key: tuple[str, str]) -> tuple[tuple[str, str], Answer]:
        return _ask(client, key, used.get(key, set()) - answered.get(key, set()))

    with (
        httpx.Client(timeout=timeout, headers=HEADERS, follow_redirects=False) as client,
        ThreadPoolExecutor(max_workers=THREADS) as pool,
    ):
        try:
            for keys in batched(due_names(db, now), BATCH):
                if time.monotonic() >= deadline:
                    break
                for key, found in pool.map(lambda k: ask(client, k), keys):
                    if found is not None:
                        _store(db, key, found, now, used.get(key, set()))
                db.commit()
        except RateLimited:
            log.info("a registry asked to slow down; the rest waits for the next run")
    _drop_unused(db)
    schedules.note_latest_check(db, now)
    db.commit()


def queue_due_latest(db: Session, *, now: datetime | None = None) -> None:
    every = schedules.every(db, schedules.LATEST)
    if every is None:
        return
    now = now or utcnow()
    last = schedules.last_latest_check(db)
    if last is not None and last > now - every:
        return
    any_package = select(InventoryItem.id).where(
        InventoryItem.source_type.in_(SOURCES), InventoryItem.ecosystem.in_(tuple(READERS))
    )
    if db.scalar(any_package.limit(1)) is None:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is None:
        enqueue(db, KIND, max_attempts=1)
    db.commit()
