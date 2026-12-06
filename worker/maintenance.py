"""Upkeep the worker runs between jobs: refreshes the nuclei-templates checkout weekly so new
exposures get caught, keeps CISA's known-exploited list (hourly), FIRST's EPSS scores (daily) and
Metasploit's module list (weekly, CVE ids and module names only) fresh with conditional requests
(nothing about the apps is sent; worker.jobs.threats calls this too, so a long scan can't delay
it), deletes cached script bodies no visit has written for a week, and once a day cleans up old
data: raw scan data past the retention window from Settings → General (the rules per table are in
app.services.retention) and the things with a fixed life (expired sessions, old sign-in attempts,
invites, unanswered MCP sign-ins, editor and command-line sign-ins and report PDF files past
their day), preview apps past their expiry with their issues and reports
(app.services.previews), and what has been in Trash 30 days (app.services.trash; the rest of
Trash is left alone, like the data of an app in it). It deletes in small batches, committing
each, so it never holds a long lock, and records what it removed. Runs in the worker loop, so
it never overlaps a Nuclei scan.

Uses: core.config, httpx, the nuclei binary, app.models, app.services (retention, previews,
report_pdf),
worker.jobs.js_cache, worker.jobs.security (exploit_data, metasploit). Used by: worker.housekeeping,
worker.jobs.threats.run.
"""

import json
import logging
import os
import shutil
import subprocess  # noqa: S404 (runs the nuclei binary with fixed arguments)
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import Select, String, cast, delete, func, select, update
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import (
    Alert,
    AppChange,
    ChangeReview,
    CheckResult,
    CloudChange,
    Detection,
    DeviceLogin,
    Event,
    Invite,
    Job,
    LoginAttempt,
    McpApproval,
    McpOAuthRequest,
    OidcLogin,
    ReportPdf,
    ServerAudit,
    UserSession,
)
from app.services import report_pdf, retention
from app.services.previews import expire_previews
from app.services.trash import purge_expired
from app.visibility import INCLUDE_ARCHIVED
from core.config import get_settings
from worker.jobs.js_cache import js_cache_path
from worker.jobs.security import exploit_data, metasploit

log = logging.getLogger("secflash.worker")

MARKER = ".secflash-refreshed"
REFRESH_EVERY = 7 * 24 * 3600
JS_CACHE_DAYS = 7


def refresh_nuclei_templates(templates: str | None = None, *, now: float | None = None) -> bool:
    """Update the templates if the last refresh is over a week old. True when it ran."""
    path = Path(templates or get_settings().nuclei_templates_dir)
    marker = path / MARKER
    now = time.time() if now is None else now
    binary = shutil.which("nuclei")
    if binary is None or not path.is_dir():
        return False
    if marker.exists() and now - marker.stat().st_mtime < REFRESH_EVERY:
        return False
    try:
        marker.touch()  # also proves the directory is writable before nuclei runs
    except OSError as exc:
        log.warning("nuclei-templates at %s is not writable: %s", path, exc)
        return False
    # No -duc here: with it, -ut silently does nothing.
    proc = subprocess.run(  # noqa: S603
        [binary, "-silent", "-ut", "-ud", str(path)],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )
    if proc.returncode != 0:
        log.warning("nuclei-templates refresh failed: %s", proc.stderr[-300:])
        # Try again at the next housekeeping in a day, not a week.
        old = now - REFRESH_EVERY + 24 * 3600
        os.utime(marker, (old, old))
        return False
    log.info("nuclei-templates refreshed")
    return True


EXPLOIT_REFRESH_EVERY = 24 * 3600
KEV_REFRESH_EVERY = 3600
EXPLOIT_RETRY_AFTER = 6 * 3600
EXPLOIT_MAX_BYTES = 50_000_000
MODULES_REFRESH_EVERY = 7 * 24 * 3600  # Metasploit's module list


@dataclass(frozen=True)
class ExploitFeed:
    name: str
    path: Path
    urls: tuple[str, ...]
    check: Callable[[bytes], object]
    every: int  # how old the file may get
    retry: int  # the wait after a failed try
    # What is kept of a download, when not all of it (Metasploit: CVE ids and module names).
    keep: Callable[[bytes], bytes] | None = None

    @property
    def tried(self) -> Path:
        return self.path.with_name(self.path.name + ".tried")

    @property
    def validators(self) -> Path:
        """Where the last download's ETag and Last-Modified are kept, for a conditional request."""
        return self.path.with_name(self.path.name + ".validators")


def _conditional(feed: ExploitFeed, url: str) -> dict[str, str]:
    """If-None-Match and If-Modified-Since for this URL; validators from one mirror mean nothing
    to the other."""
    if not feed.path.exists() or not feed.validators.exists():
        return {}
    try:
        saved = json.loads(feed.validators.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(saved, dict) or saved.get("url") != url:
        return {}
    out = {"If-None-Match": saved.get("etag"), "If-Modified-Since": saved.get("last_modified")}
    return {k: str(v) for k, v in out.items() if v}


def _save_download(feed: ExploitFeed, url: str, r: httpx.Response, now: float) -> None:
    tmp = feed.path.with_name(f"{feed.path.name}.{os.getpid()}.tmp")
    tmp.write_bytes(feed.keep(r.content) if feed.keep else r.content)
    os.replace(tmp, feed.path)
    os.utime(feed.path, (now, now))
    feed.validators.write_text(
        json.dumps(
            {
                "url": url,
                "etag": r.headers.get("etag"),
                "last_modified": r.headers.get("last-modified"),
            }
        ),
        encoding="utf-8",
    )
    feed.tried.unlink(missing_ok=True)


def _download(c: httpx.Client, feed: ExploitFeed, now: float) -> str:
    """Try each URL. Returns "updated", "unchanged" or "failed: why"."""
    feed.path.parent.mkdir(parents=True, exist_ok=True)
    feed.tried.touch()
    os.utime(feed.tried, (now, now))
    why = "no answer"
    for url in feed.urls:
        try:
            r = c.get(url, headers=_conditional(feed, url))
            if r.status_code == 304:
                os.utime(feed.path, (now, now))
                feed.tried.unlink(missing_ok=True)
                return "unchanged"
            if r.status_code != 200 or len(r.content) > EXPLOIT_MAX_BYTES:
                why = f"HTTP {r.status_code}"
                log.warning("%s download from %s: HTTP %s", feed.name, url, r.status_code)
                continue
            feed.check(r.content)
        except (httpx.HTTPError, ValueError, OSError, EOFError, zlib.error) as exc:
            why = type(exc).__name__
            log.warning("%s download from %s failed: %s", feed.name, url, exc)
            continue
        _save_download(feed, url, r, now)
        log.info("%s data updated", feed.name)
        return "updated"
    return f"failed: {why}"


def refresh_exploit_data(
    *,
    now: float | None = None,
    client: httpx.Client | None = None,
    outcome: dict[str, str] | None = None,
) -> list[str]:
    """Refresh CISA's KEV catalogue (hourly), FIRST's EPSS scores (daily) and Metasploit's module
    list (weekly, only CVE ids and module names kept) when ours are that old or missing. Asks with
    the validators of the last download, so an unchanged file isn't sent again. A file is only
    replaced by one that reads as that file. A failed try waits an hour for KEV, 6 hours for
    EPSS and a day for the module list (housekeeping runs every 30 s). Returns the feeds updated
    ("kev", "epss", "metasploit"); `outcome` gets "updated", "unchanged" or "failed: why" per
    feed tried."""
    now = time.time() if now is None else now
    feeds = (
        ExploitFeed(
            "kev",
            exploit_data.kev_path(),
            exploit_data.KEV_URLS,
            exploit_data.parse_kev,
            KEV_REFRESH_EVERY,
            KEV_REFRESH_EVERY,
        ),
        ExploitFeed(
            "epss",
            exploit_data.epss_path(),
            (exploit_data.EPSS_URL,),
            exploit_data.check_epss,
            EXPLOIT_REFRESH_EVERY,
            EXPLOIT_RETRY_AFTER,
        ),
        ExploitFeed(
            "metasploit",
            metasploit.path(),
            (metasploit.URL,),
            metasploit.reduce,
            MODULES_REFRESH_EVERY,
            EXPLOIT_REFRESH_EVERY,
            keep=metasploit.reduce,
        ),
    )
    due = []
    for feed in feeds:
        if feed.path.exists() and now - feed.path.stat().st_mtime < feed.every:
            continue
        if feed.tried.exists() and now - feed.tried.stat().st_mtime < feed.retry:
            continue
        due.append(feed)
    if not due:
        return []
    done: list[str] = []
    c = client or httpx.Client(
        timeout=120, follow_redirects=True, headers={"User-Agent": "SecFlash (self-hosted)"}
    )
    try:
        for feed in due:
            result = _download(c, feed, now)
            if outcome is not None:
                outcome[feed.name] = result
            if result == "updated":
                done.append(feed.name)
    finally:
        if client is None:
            c.close()
    return done


def prune_js_cache(*, now: float | None = None) -> int:
    """Delete js-cache files older than a week. Each page visit rewrites the scripts it saw, so
    only scripts a site stopped serving go. Returns how many were deleted."""
    cache = js_cache_path()
    if not cache.is_dir():
        return 0
    cutoff = (time.time() if now is None else now) - JS_CACHE_DAYS * 24 * 3600
    gone = 0
    for f in cache.glob("*.js"):
        try:
            if f.stat().st_mtime < cutoff:
                f.unlink()
                gone += 1
        except FileNotFoundError:
            continue  # a parallel prune or a fresh write got there first
    if gone:
        log.info("deleted %d cached scripts older than %d days", gone, JS_CACHE_DAYS)
    return gone


CLEANUP_EVERY = timedelta(days=1)
BATCH = 500  # rows per statement; each batch commits on its own
FINISHED = ("done", "failed", "cancelled")


def _in_batches(
    db: Session, model: Any, ids: Callable[[], Select[Any]], change: dict[str, Any] | None = None
) -> int:
    """Delete (or, with `change`, update) the rows `ids()` picks, BATCH at a time, committing each
    batch. `ids` must stop picking a row once it is handled. Returns how many rows."""
    total = 0
    while True:
        picked = list(db.scalars(ids().limit(BATCH)))
        if not picked:
            return total
        where = model.id.in_(picked)
        if change is None:
            db.execute(delete(model).where(where).execution_options(synchronize_session=False))
        else:
            db.execute(
                update(model)
                .where(where)
                .values(**change)
                .execution_options(synchronize_session=False)
            )
        db.commit()
        total += len(picked)
        if len(picked) < BATCH:
            return total


def _not_empty(column: Any) -> Any:
    """A JSON column that holds more than {} (Postgres json has no = operator, so as text)."""
    return cast(column, String) != "{}"


def _trim_scan_jobs(db: Session, cutoff: datetime) -> int:
    """A scan's finished jobs from before cutoff keep their row (an old report still lists what
    ran and how it ended) but lose their inputs, and their error log keeps its first line."""
    total = 0
    while True:
        jobs = list(
            db.scalars(
                select(Job)
                .where(
                    Job.scan_id.is_not(None),
                    Job.status.in_(FINISHED),
                    Job.created_at < cutoff,
                    _not_empty(Job.payload) | Job.last_error.contains("\n"),
                )
                .limit(BATCH)
            )
        )
        for job in jobs:
            job.payload = {}
            job.last_error = (job.last_error or "").splitlines()[0][:300] if job.last_error else ""
        db.commit()
        total += len(jobs)
        if len(jobs) < BATCH:
            return total


def _prune_raw(db: Session, cutoff: datetime) -> dict[str, int]:
    """Raw scan data older than cutoff, per app.services.retention.RAW."""
    newest_result = select(func.max(CheckResult.id)).group_by(
        CheckResult.app_id, CheckResult.source
    )
    newest_audit = select(func.max(ServerAudit.id)).group_by(ServerAudit.server_id)
    return {
        "check_results": _in_batches(
            db,
            CheckResult,
            lambda: select(CheckResult.id).where(
                CheckResult.at < cutoff, CheckResult.id.not_in(newest_result)
            ),
        ),
        # Jobs outside a scan (alert sends, server audits) go; a scan's are trimmed.
        "jobs": _in_batches(
            db,
            Job,
            lambda: select(Job.id).where(
                Job.scan_id.is_(None), Job.status.in_(FINISHED), Job.created_at < cutoff
            ),
        )
        + _trim_scan_jobs(db, cutoff),
        "server_audits": _in_batches(
            db,
            ServerAudit,
            lambda: select(ServerAudit.id).where(
                ServerAudit.created_at < cutoff,
                ServerAudit.id.not_in(newest_audit),
                _not_empty(ServerAudit.data),
            ),
            change={"data": {}},
        ),
        "alerts": _in_batches(
            db,
            Alert,
            lambda: select(Alert.id).where(Alert.seen_at.is_not(None), Alert.at < cutoff),
        ),
        "events": _in_batches(db, Event, lambda: select(Event.id).where(Event.at < cutoff)),
        "mcp_approvals": _in_batches(
            db,
            McpApproval,
            lambda: select(McpApproval.id).where(
                McpApproval.status.not_in(("pending", "running")),
                McpApproval.created_at < cutoff,
            ),
        ),
        "app_changes": _in_batches(
            db, AppChange, lambda: select(AppChange.id).where(AppChange.at < cutoff)
        ),
        "cloud_changes": _in_batches(
            db, CloudChange, lambda: select(CloudChange.id).where(CloudChange.at < cutoff)
        ),
        "change_reviews": _in_batches(
            db,
            ChangeReview,
            lambda: select(ChangeReview.id).where(ChangeReview.created_at < cutoff),
        ),
        "detections": _in_batches(
            db, Detection, lambda: select(Detection.id).where(Detection.at < cutoff)
        ),
    }


def _prune_fixed(db: Session, now: datetime) -> dict[str, int]:
    """What has a fixed life whatever the setting (app.services.retention.FIXED)."""
    day, month = now - timedelta(days=1), now - timedelta(days=30)
    return {
        "user_sessions": _in_batches(
            db, UserSession, lambda: select(UserSession.id).where(UserSession.expires_at < day)
        ),
        "login_attempts": _in_batches(
            db, LoginAttempt, lambda: select(LoginAttempt.id).where(LoginAttempt.at < month)
        ),
        "invites": _in_batches(
            db,
            Invite,
            lambda: select(Invite.id).where(
                (Invite.used_at < month) | (Invite.used_at.is_(None) & (Invite.expires_at < month))
            ),
        ),
        "mcp_oauth_requests": _in_batches(
            db,
            McpOAuthRequest,
            lambda: select(McpOAuthRequest.id).where(McpOAuthRequest.expires_at < day),
        ),
        "device_logins": _in_batches(
            db, DeviceLogin, lambda: select(DeviceLogin.id).where(DeviceLogin.expires_at < day)
        ),
        "oidc_logins": _in_batches(
            db, OidcLogin, lambda: select(OidcLogin.id).where(OidcLogin.expires_at < day)
        ),
        "report_pdfs": _in_batches(db, ReportPdf, lambda: report_pdf.expired(now)),
    }


def prune_old_data(db: Session, *, now: datetime | None = None) -> dict[str, int]:
    """Delete raw data past the retention window and what has a fixed life. Returns rows per
    table (only tables where something went) and records it as the last cleanup."""
    now = now or utcnow()
    days = retention.get_days(db)
    db.info[INCLUDE_ARCHIVED] = True  # an archived app's history ages like any other
    removed = _prune_fixed(db, now)
    removed["preview_apps"] = expire_previews(db, now)
    db.commit()
    removed.update(purge_expired(db, now))  # Trash older than 30 days; Trash is never pruned
    if days is not None:
        removed.update(_prune_raw(db, now - timedelta(days=days)))
    removed = {k: v for k, v in removed.items() if v}
    retention.record_cleanup(db, now, days, removed)
    db.commit()
    if removed:
        log.info("cleanup removed %s", removed)
    return removed


def daily_cleanup(db: Session, *, now: datetime | None = None) -> bool:
    """Run prune_old_data when the last cleanup is a day old or it never ran. True when it ran."""
    now = now or utcnow()
    last = retention.last_cleanup_at(db)
    if last is not None and now - last < CLEANUP_EVERY:
        return False
    prune_old_data(db, now=now)
    return True
