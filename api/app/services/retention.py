"""Data retention: how long raw scan data is kept (Settings → General, admins only), what "raw"
means per table, and the record of the last cleanup. The worker's daily cleanup
(worker.maintenance.prune_old_data) does the deleting; this module holds the rules both sides
show and share.

Raw data goes once it is older than the window (30, 90 by default, 180 or 365 days; or never):
check results, finished jobs' details, server audits' raw data, read alerts, the activity log,
answered MCP approvals and the changes the hourly drift check noticed. Findings and their
history, scans with their summaries and report scores and speed runs are always kept. Some
things have a fixed life whatever the setting (expired sessions, old sign-in attempts and
invites, the script cache and HAR files after 7 days, report PDF files after a day).

Uses: app.services (settings, limits: a plan's ceiling on the window).
Used by: app.routes.settings, worker.maintenance.
"""

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.services import limits
from app.services.settings import get_setting, set_setting

KEY = "retention_days"
LAST_KEY = "retention_last_cleanup"
OPTIONS: tuple[int | None, ...] = (30, 90, 180, 365, None)  # None: forever
DEFAULT = 90


@dataclass(frozen=True)
class Rule:
    """One kind of data and what happens to it. `table` names it in the cleanup record."""

    table: str
    label: str
    what: str


# Pruned once older than the window.
RAW: tuple[Rule, ...] = (
    Rule(
        "check_results",
        "Check results",
        "What each check saw (headers, DNS records, raw tool output). The newest per app and "
        "check always stays, so every page keeps showing it.",
    ),
    Rule(
        "jobs",
        "Scan job details",
        "Each finished job's inputs and error log; the error keeps its first line, so an old "
        "report still says what failed. Jobs outside scans (alert sends, server audits) are "
        "removed.",
    ),
    Rule(
        "server_audits",
        "Server audit data",
        "The raw data an audit collected. Each audit's findings, and the newest audit per "
        "server in full, stay.",
    ),
    Rule("alerts", "Read alerts", "Alerts marked seen. Unread alerts stay."),
    Rule("events", "Activity log", "Log entries older than the window."),
    Rule(
        "mcp_approvals",
        "MCP approvals",
        "Answered or expired Ask first requests, with their arguments and results.",
    ),
    Rule(
        "app_changes",
        "App changes",
        "What the hourly look saw change on an app: DNS, certificate, headers and scripts.",
    ),
    Rule(
        "cloud_changes",
        "Hosting changes",
        "What a hosting check saw change since the one before: firewall rules and settings.",
    ),
    Rule(
        "change_reviews",
        "Pull request reviews",
        "What each review found a pull request added. The comments on GitHub stay.",
    ),
    Rule(
        "detections",
        "Detections",
        "What the host watch saw change on the box. The baseline and what you marked as expected "
        "stay.",
    ),
)

KEPT: tuple[str, ...] = (
    "Findings and their history (when each was seen, fixed, ignored or reopened)",
    "Scans with their summaries and report scores",
    "Speed runs (the speed trend)",
    "Apps, servers, projects, users and settings",
)

FIXED: tuple[str, ...] = (
    "Expired login sessions: removed the next day",
    "Sign-in attempts: 30 days",
    "Unanswered MCP sign-ins: a day",
    "Sign-ins from the editor add-on and the secflash command: a day",
    "Unfinished sign-ins through your provider: a day",
    "Used and expired invite links: 30 days",
    "Cached scripts and HAR files: 7 days",
    "Report PDF files: a day",
    "Threats nothing of yours ever matched (Watching): 90 days",
)


def get_days(db: Session) -> int | None:
    """The window in days, or None for forever. Anything unreadable is the default."""
    raw = get_setting(db, KEY)
    if raw == "forever":
        days = None
    else:
        days = int(raw) if raw.isdigit() and int(raw) in OPTIONS else DEFAULT
    # A plan's ceiling wins over a longer window saved before it (app.services.limits).
    ceiling = max_days(db)
    return ceiling if ceiling is not None and (days is None or days > ceiling) else days


def max_days(db: Session) -> int | None:
    """The longest window this install may pick, or None when any is fine."""
    return limits.get(db).retention_days


def set_days(db: Session, days: int | None) -> None:
    if days not in OPTIONS:
        raise ValueError("Keep raw data 30, 90, 180 or 365 days, or forever.")
    limits.check_retention(db, days)
    set_setting(db, KEY, "forever" if days is None else str(days))


def last_cleanup(db: Session) -> dict[str, Any] | None:
    """{"at": ISO time, "days": the window then, "removed": {table: rows}} or None."""
    raw = get_setting(db, LAST_KEY)
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def last_cleanup_at(db: Session) -> datetime | None:
    found = last_cleanup(db)
    try:
        return datetime.fromisoformat(str(found["at"])) if found else None
    except (KeyError, ValueError):
        return None


def record_cleanup(db: Session, at: datetime, days: int | None, removed: dict[str, int]) -> None:
    set_setting(
        db,
        LAST_KEY,
        json.dumps({"at": at.isoformat(), "days": days, "removed": removed}),
    )
