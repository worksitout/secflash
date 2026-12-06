"""The package health lookup (job package_health, light worker, no heavy tool), once a day and only
while an admin has it on (app.services.package_health): finds the repo behind each app package
and asks OpenSSF Scorecard's API (api.securityscorecards.dev, data CDLA-Permissive-2.0) for its
score. The repo comes from the package name for Go modules on github.com, and from npm's or PyPI's
page for the package (a GET with the package name only), asked again after 30 days. Scorecard gets
the repo address only: github.com/owner/name, nothing about the app. A repo's score is kept a
week (Scorecard scores each repo about weekly). Two threads, a cap per run and a time budget keep
it gentle; a 429 from any of them ends the run, and a failed read keeps the last answer.
Uses: httpx, app.models, app.services.package_health, worker.queue, worker.jobs.threats
(inventory, latest). Used by: worker.main, worker.light.
"""

import logging
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import delete, select, tuple_
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import InventoryItem, Job, PackageHealth
from app.services import package_health
from worker.jobs.threats.inventory import norm_name
from worker.jobs.threats.latest import HEADERS, NPM_URL, PYPI_URL, SOURCES
from worker.queue import enqueue

log = logging.getLogger("secflash.worker.health")

KIND = "package_health"
SCORECARD_URL = "https://api.securityscorecards.dev/projects/{repo}"
ECOSYSTEMS = ("npm", "PyPI", "Go")
EVERY = timedelta(hours=23)  # a little under a day, so the daily run never skips
REPO_FRESH = timedelta(days=30)
SCORE_FRESH = timedelta(days=7)
MAX_REPO_LOOKUPS = 600
MAX_SCORE_LOOKUPS = 400
THREADS = 2
BATCH = 20
TIME_BUDGET = 100.0  # seconds; alerts wait behind this job on the light worker
MAX_BYTES = 2_000_000
_REPO = re.compile(r"(?:github\.com|gitlab\.com)[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$")
# PyPI's project_urls keys that point at the code, best first.
SOURCE_KEYS = ("source", "source code", "repository", "code", "github", "homepage", "home")


class RateLimited(RuntimeError):
    """A service asked us to slow down."""


def repo_of(url: object) -> str:
    """github.com/owner/name (or gitlab.com/...) from any spelling of a repo address, else ""."""
    if not isinstance(url, str):
        return ""
    m = _REPO.search(url.strip())
    if not m:
        return ""
    host = "gitlab.com" if "gitlab.com" in url else "github.com"
    return f"{host}/{m.group(1)}/{m.group(2)}"[:255]


def go_repo(name: str) -> str:
    parts = name.split("/")
    return "/".join(parts[:3]) if len(parts) >= 3 and parts[0] == "github.com" else ""


def _get(client: httpx.Client, url: str) -> dict[str, Any] | None:
    """The JSON at url; {} for a 404, None for no answer."""
    with client.stream("GET", url) as r:
        if r.status_code == 404:
            return {}
        if r.status_code == 429:
            raise RateLimited(url)
        if r.status_code != 200:
            return None
        raw = bytearray()
        for chunk in r.iter_bytes():
            raw += chunk
            if len(raw) > MAX_BYTES:
                return None
    try:
        doc = httpx.Response(200, content=bytes(raw)).json()
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


_NPM_SHORT = re.compile(r"^(?:github:)?([\w.-]+)/([\w.-]+)$")


def npm_repo(doc: dict[str, Any]) -> str:
    repo = doc.get("repository")
    url = repo.get("url") if isinstance(repo, dict) else repo
    short = _NPM_SHORT.match(url.strip()) if isinstance(url, str) else None
    if short:  # npm's shorthand: "owner/name" or "github:owner/name"
        return f"github.com/{short.group(1)}/{short.group(2)}"
    return repo_of(url) or repo_of(doc.get("homepage"))


def pypi_repo(doc: dict[str, Any]) -> str:
    found = doc.get("info")
    info: dict[str, Any] = found if isinstance(found, dict) else {}
    listed = info.get("project_urls")
    urls: dict[str, Any] = listed if isinstance(listed, dict) else {}
    named = {str(k).lower(): v for k, v in urls.items()}
    for wanted in SOURCE_KEYS:
        found = repo_of(named.get(wanted))
        if found:
            return found
    for value in urls.values():
        if found := repo_of(value):
            return found
    return repo_of(info.get("home_page"))


UNLISTED = "!"  # find_repo's answer for a name the registry doesn't know: a private package


def find_repo(client: httpx.Client, ecosystem: str, name: str) -> str | None:
    """The package's repo, "" when it names none, UNLISTED when the registry doesn't know the
    name, None when there was no answer."""
    if ecosystem == "Go":
        return go_repo(name)
    if ecosystem == "npm":
        doc = _get(client, NPM_URL.format(name=quote(name, safe="")))
        return None if doc is None else (npm_repo(doc) if doc else UNLISTED)
    doc = _get(client, PYPI_URL.format(name=quote(norm_name("PyPI", name), safe="")))
    return None if doc is None else (pypi_repo(doc) if doc else UNLISTED)


def scorecard(doc: dict[str, Any]) -> tuple[float | None, dict[str, int]]:
    """The score and each check's score from one Scorecard answer."""
    score = doc.get("score")
    checks = {
        str(c["name"]): int(c["score"])
        for c in doc.get("checks") or []
        if isinstance(c, dict)
        and isinstance(c.get("name"), str)
        and isinstance(c.get("score"), int)
    }
    return (float(score) if isinstance(score, (int, float)) else None), checks


def ask_scorecard(
    client: httpx.Client, repo: str
) -> tuple[str, float | None, dict[str, int]] | None:
    """(state, score, checks), or None when there was no answer."""
    doc = _get(client, SCORECARD_URL.format(repo=repo))
    if doc is None:
        return None
    if not doc:
        return "not_scored", None, {}
    score, checks = scorecard(doc)
    return ("scored", score, checks) if score is not None else ("not_scored", None, {})


def used(db: Session) -> list[tuple[str, str]]:
    rows = db.execute(
        select(InventoryItem.ecosystem, InventoryItem.name)
        .where(InventoryItem.source_type.in_(SOURCES), InventoryItem.ecosystem.in_(ECOSYSTEMS))
        .distinct()
    )
    return sorted((r[0], r[1]) for r in rows)


def _rows(db: Session, keys: list[tuple[str, str]]) -> dict[tuple[str, str], PackageHealth]:
    have = {(r.ecosystem, r.name): r for r in db.scalars(select(PackageHealth))}
    for key in keys:
        if key not in have:
            have[key] = PackageHealth(ecosystem=key[0], name=key[1], repo="", state="", checks={})
            db.add(have[key])
    return have


def _drop_unused(db: Session) -> None:
    used_now = select(InventoryItem.ecosystem, InventoryItem.name).where(
        InventoryItem.source_type.in_(SOURCES)
    )
    db.execute(
        delete(PackageHealth).where(
            tuple_(PackageHealth.ecosystem, PackageHealth.name).not_in(used_now)
        )
    )


def run_health(
    db: Session, *, now: datetime | None = None, client: httpx.Client | None = None
) -> None:
    """One run. Does nothing (sends nothing) when the switch is off."""
    if not package_health.is_on(db):
        return
    now = now or utcnow()
    deadline = time.monotonic() + TIME_BUDGET
    keys = used(db)
    rows = _rows(db, keys)
    own = client is None
    client = client or httpx.Client(
        timeout=httpx.Timeout(15, connect=5), headers=HEADERS, follow_redirects=False
    )
    try:
        with ThreadPoolExecutor(max_workers=THREADS) as pool:
            _repos(db, client, pool, rows, keys, now, deadline)
            _scores(db, client, pool, rows, keys, now, deadline)
    except RateLimited:
        log.info("a service asked to slow down; the rest waits for the next run")
    finally:
        if own:
            client.close()
    db.commit()
    _drop_unused(db)
    package_health.note_run(db, now)
    db.commit()


def _repos(
    db: Session,
    client: httpx.Client,
    pool: ThreadPoolExecutor,
    rows: dict[tuple[str, str], PackageHealth],
    keys: list[tuple[str, str]],
    now: datetime,
    deadline: float,
) -> None:
    def stale(row: PackageHealth) -> bool:
        return row.repo_checked_at is None or row.repo_checked_at <= now - REPO_FRESH

    due = [k for k in keys if stale(rows[k])][:MAX_REPO_LOOKUPS]
    for start in range(0, len(due), BATCH):
        if time.monotonic() >= deadline:
            return
        part = due[start : start + BATCH]

        def ask(key: tuple[str, str]) -> tuple[tuple[str, str], str | None]:
            try:
                return key, find_repo(client, *key)
            except httpx.HTTPError as exc:
                log.info("no repo answer for one package: %s", type(exc).__name__)
                return key, None

        for key, repo in pool.map(ask, part):
            if repo is None:
                continue
            row = rows[key]
            state = "unlisted" if repo == UNLISTED else "no_repo"
            repo = "" if repo == UNLISTED else repo
            if repo != row.repo:
                row.scored_at, row.score, row.checks = None, None, {}
            row.repo, row.repo_checked_at = repo, now
            if not repo:
                row.state = state
            elif row.state in ("no_repo", "unlisted"):
                row.state = ""
        db.commit()


def _scores(
    db: Session,
    client: httpx.Client,
    pool: ThreadPoolExecutor,
    rows: dict[tuple[str, str], PackageHealth],
    keys: list[tuple[str, str]],
    now: datetime,
    deadline: float,
) -> None:
    """One question per repo: packages from one monorepo share the answer."""
    by_repo: dict[str, list[PackageHealth]] = {}
    for key in keys:
        row = rows[key]
        if row.repo and (row.scored_at is None or row.scored_at <= now - SCORE_FRESH):
            by_repo.setdefault(row.repo, []).append(row)
    repos = sorted(by_repo)[:MAX_SCORE_LOOKUPS]
    for start in range(0, len(repos), BATCH):
        if time.monotonic() >= deadline:
            return
        part = repos[start : start + BATCH]

        def ask(repo: str) -> tuple[str, tuple[str, float | None, dict[str, int]] | None]:
            try:
                return repo, ask_scorecard(client, repo)
            except httpx.HTTPError as exc:
                log.info("no Scorecard answer for one repo: %s", type(exc).__name__)
                return repo, None

        for repo, answer in pool.map(ask, part):
            if answer is None:
                continue
            state, score, checks = answer
            for row in by_repo[repo]:
                row.state, row.score, row.checks, row.scored_at = state, score, checks, now
        db.commit()


def queue_due_health(db: Session, *, now: datetime | None = None) -> None:
    if not package_health.is_on(db):
        return
    now = now or utcnow()
    last = package_health.last_at(db)
    if last and datetime.fromisoformat(last) > now - EVERY:
        return
    any_package = select(InventoryItem.id).where(
        InventoryItem.source_type.in_(SOURCES), InventoryItem.ecosystem.in_(ECOSYSTEMS)
    )
    if db.scalar(any_package.limit(1)) is None:
        return
    waiting = select(Job.id).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    if db.scalar(waiting.limit(1)) is None:
        enqueue(db, KIND, max_attempts=1)
    db.commit()
