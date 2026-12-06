"""Decides which findings become alerts, writes them to the feed, and queues delivery.

Specific alerts: app down or back up, certificate or domain expiring, new script source,
new leaked key, issue came back, issue rose to critical, an MCP call waiting for approval, the
GitHub issues sync paused because the repo turned public, a notable change the hourly drift check
saw on an app (app_changed, made by worker.jobs.drift.run), a notable change between two checks
of a hosting account (cloud_changed, made by worker.jobs.cloud.changes), a change the host watch
saw on the box (detection, made by worker.jobs.detect.alerts), an app that keeps answering slowly
(app_slow, made by worker.jobs.slow), what the updates and backup watch sees on the box
(server_updates, backup_stale, made by worker.jobs.server.watch), a newer container image Diun
reported (image_update, made by app.services.newer_images) and a sign that a site was hijacked or
defaced (site_hijack, from the issues of worker.jobs.site_watch: one per issue, when it starts or
comes back), a heartbeat that missed its ping, reported a failure or is pinging again
(heartbeat_missed, heartbeat_back, made by worker.jobs.heartbeats) and names that appeared under
a domain (new_subdomain, made by app.services.domain_names_alert: one per look, a name told
once). Other new critical issues are
grouped into one alert per check run, and so are other
new medium issues (new_medium) and issues that came back (issue_came_back), where an issue is told
again at most once per CAME_BACK_QUIET (an uploaded app scanned again flips its issues often).
After each scan, a big drop in an area's score alerts too. An app's first scan only alerts for
downtime, so adding an app isn't a flood. Also: which kinds are
on (the master switches: a kind that is off is never created; with nothing saved, every kind but
DEFAULT_OFF; app.services.alert_topics splits some kinds further and holds the numbers)
and which channels are set up (yes or no only), and which of them failed the last time
they sent and since when (channel_health, failing_channels). Where each alert goes is decided
per channel by app.services.channel_rules.
The same alert again within a day (same kind, app and title, whichever issue it is about: several
issues can share a title, like keys on different lines of one file) is counted on the first one
(repeats, last_seen_at), takes on the new issues and is marked unread: no new row, no new
message. Site down and its back-up alerts, critical detections, MCP approvals and tests are never
folded.
Two more kinds are made on a timer, not by a finding: the timed test alert
(app.services.alert_tests) and a reminder for an issue that stays open
(app.services.alert_followup).
An alert about one issue carries a short body (app.services.alert_text), not the issue's full
summary: the link opens the issue for the rest. Every title and message is worded by
app.services.alert_texts (the default, or an admin's own text).
Uses: app.models.Alert, app.services (alert_text, alert_texts, settings, summary), worker.queue.
Used by: app.services (findings, scans, server_audits, channel_rules, alert_tests,
alert_followup), app.routes.alerts, app.mcptools.alerts.
"""

from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Alert, App, Finding, Scan, Setting
from app.services.alert_text import alert_body
from app.services.alert_texts import Texts, texts
from app.services.events import log_event
from app.services.settings import get_setting, is_set, set_setting
from core.findings import SEVERITY_RANK

if TYPE_CHECKING:
    from app.services.findings import RecordOutcome

ALL_KINDS = [
    "app_down",
    "app_up",
    "ssl_expiring",
    "domain_expiring",
    "new_script",
    "new_leak",
    "issue_came_back",
    "new_critical",
    "issue_worse",
    "score_dropped",
    "server_new_issue",
    "server_health",
    "server_down",
    "server_up",
    "cloud_new_issue",
    "cloud_changed",
    "threat_affects_you",
    "app_changed",
    "detection",
    "mcp_approval",
    "github_sync_paused",
    "app_slow",
    "new_medium",
    "server_updates",
    "backup_stale",
    "image_update",
    "site_hijack",
    "heartbeat_missed",
    "heartbeat_back",
    "new_subdomain",
]
# Off until someone switches them on: useful to know, not worth a message on a fresh install.
# Everything else is on. (Alerts → What to alert on shows the same defaults.)
DEFAULT_OFF = frozenset(
    {
        "score_dropped",
        "server_new_issue",
        "new_script",
        "cloud_new_issue",
        "cloud_changed",
        "app_changed",
        "app_slow",
        "new_medium",
    }
)
# Points an area's score must fall between two scans to alert. Speed is noisier (PageSpeed
# Insights varies run to run), so it needs a bigger drop.
SCORE_DROP = {"security": 10, "email": 10, "re_exposure": 10, "speed": 15}
AREA_NAME = {
    "security": "Security",
    "email": "Email",
    "re_exposure": "RE exposure",
    "speed": "Speed",
}


# Sent the moment they fire, whatever a channel's quiet hours, rate limit or daily cap say: a
# site that is down can't wait for the morning.
ALWAYS_NOW = frozenset({"app_down", "server_down"})
# One more: a critical detection. Its kind can wait (a cron file changed), its critical ones can't:
# a new SSH key, an account with root's user ID, changed sudo rules, a preloaded library, a root
# login from a new address, a login after many failed tries.
URGENT_DETECTION = ("detection", "critical")
# And a critical sign of a hijacked site: a form that sends passwords to another site, the host
# on a list of malware addresses, a defaced or phishing page.
URGENT_HIJACK = ("site_hijack", "critical")
SITE_WATCH_CHECKS = "sitewatch."  # worker.jobs.site_watch.findings.PREFIX
# The same alert within this long is one alert with a count. A day: a problem that stays says
# so once a day, not every five minutes.
REPEAT_WINDOW = timedelta(hours=24)
# An issue that came back is told at most once in this long. An uploaded app sent again, or a
# scan that sees a little less one time, flips an issue between fixed and came back.
CAME_BACK_QUIET = timedelta(days=7)
CAME_BACK = "issue_came_back"
# Made on a timer by app.services.alert_tests and alert_followup. Neither is a topic with a
# switch: each has its own switch at the top of the Alerts page.
DRILL = "drill"  # the timed test alert (the kind keeps its old name, so old rows stay valid)
REMINDER = "issue_reminder"  # "Still open after 5 days"
# Never folded into an earlier one: each outage and recovery is its own event, an approval needs
# its own answer, a test must arrive, a reminder is made on its own timing.
NEVER_FOLDED = ALWAYS_NOW | {"app_up", "server_up", "mcp_approval", "test", DRILL, REMINDER}


# New issues with no alert of their own: one alert per check run for each of these severities.
GROUPED = {"critical": "new_critical", "medium": "new_medium"}


def urgent(kind: str, severity: str | None) -> bool:
    """Whether an alert goes out at once, through quiet hours, rate limits and the daily cap."""
    return kind in ALWAYS_NOW or (kind, severity) in (URGENT_DETECTION, URGENT_HIJACK)


def kind_for(f: Finding) -> str | None:
    c = f.check_id
    if c == "uptime.down":
        return "app_down"
    if c in ("tls.cert_expiring", "tls.invalid_cert"):
        return "ssl_expiring"
    if c == "domain.expiring":
        return "domain_expiring"
    if c == "scripts.new_third_party":
        return "new_script"
    if c.startswith(SITE_WATCH_CHECKS):
        return "site_hijack"
    if c.startswith("keys.") and f.severity != "info":
        return "new_leak"
    if f.severity in GROUPED:
        return GROUPED[str(f.severity)]
    return None


def enabled_kinds(db: Session) -> set[str]:
    """The kinds that are on: the saved list, or with nothing saved every kind but DEFAULT_OFF."""
    raw = get_setting(db, "alerts_enabled")
    if not raw:
        return set(ALL_KINDS) - DEFAULT_OFF
    return {k.strip() for k in raw.split(",") if k.strip()}


def save_enabled_kinds(db: Session, on: set[str]) -> None:
    """Store which kinds are on, as the dashboard does: the comma list, or "none" for all off
    (empty would mean all)."""
    picked = [k for k in ALL_KINDS if k in on]
    set_setting(db, "alerts_enabled", ",".join(picked) if picked else "none")


# Alert channels in delivery order, and the settings each needs before it sends anything.
CHANNELS = (
    "email",
    "ntfy",
    "telegram",
    "webhook",
    "slack",
    "discord",
    "teams",
    "matrix",
    "googlechat",
    "pagerduty",
)
# The Integrations pop-up opened on its Alert channels category (web: lib/integrations).
CHANNELS_LINK = "?integrations=channels"
_CHANNEL_KEYS = {
    "email": ("smtp_host", "alert_email_to"),
    "ntfy": ("ntfy_url",),
    "telegram": ("telegram_url",),
    "webhook": ("webhook_url",),
    "slack": ("slack_webhook_url",),
    "discord": ("discord_webhook_url",),
    "teams": ("teams_webhook_url",),
    "matrix": ("matrix_access_token", "matrix_homeserver", "matrix_room_id"),
    "googlechat": ("googlechat_webhook_url",),
    "pagerduty": ("pagerduty_key",),
}


def connected_channels(db: Session) -> dict[str, bool]:
    """Which channels are set up (the same rule as delivery and the Integrations cards). Only
    whether each is set: never the address, key or secret itself."""
    return {ch: all(is_set(db, k) for k in _CHANNEL_KEYS[ch]) for ch in CHANNELS}


def channels_saved_at(db: Session, channels: Sequence[str]) -> datetime | None:
    """When the newest of these channels' addresses or keys was last saved."""
    keys = [key for ch in channels for key in _CHANNEL_KEYS[ch]]
    if not keys:
        return None
    return db.scalar(select(func.max(Setting.updated_at)).where(Setting.key.in_(keys)))


# How far back channel_health reads, and the states that say a message really went out.
_LOOK_BACK = 200
_WENT_OUT = ("sent", "resolving", "resolved")


def channel_health(db: Session) -> dict[str, tuple[bool, datetime]]:
    """How each connected channel's newest try to send ended: (True, when that alert was made)
    when it went out, (False, since when) when it ended in an error (a webhook that was deleted
    on the other side, say). "Since" is the oldest of the errors in a row. A channel that never
    tried isn't in it: "off", "held", "skipped" and "muted" are no try, and an error from before
    the channel's address was last saved says nothing about the new one."""
    went_out: dict[str, datetime] = {}
    errors: dict[str, list[datetime]] = {}
    newest = select(Alert.at, Alert.delivery).order_by(Alert.id.desc()).limit(_LOOK_BACK)
    for at, delivery in db.execute(newest):
        for channel, state in (delivery or {}).items():
            if channel in went_out:
                continue
            if str(state).startswith("error"):
                errors.setdefault(channel, []).append(at)
            elif state in _WENT_OUT:
                went_out[channel] = at
    connected = connected_channels(db)
    health: dict[str, tuple[bool, datetime]] = {}
    for channel in CHANNELS:
        if not connected[channel]:
            continue
        failed = errors.get(channel, [])
        if failed:
            saved = db.scalar(
                select(func.max(Setting.updated_at)).where(Setting.key.in_(_CHANNEL_KEYS[channel]))
            )
            failed = [at for at in failed if saved is None or at >= saved]
        if failed:
            health[channel] = (False, min(failed))
        elif channel in went_out and channel not in errors:
            health[channel] = (True, went_out[channel])
    return health


def failing_channels(db: Session) -> set[str]:
    """The connected channels whose newest try to send ended in an error."""
    return {channel for channel, (ok, _) in channel_health(db).items() if not ok}


def create_alert(
    db: Session,
    kind: str,
    title: str,
    message: str = "",
    *,
    app: App | None = None,
    finding: Finding | None = None,
    also: Sequence[Finding] = (),
    only_channel: str | None = None,
    severity: str | None = None,
    link: str | None = None,
) -> Alert:
    """Add an alert to the feed and queue its delivery. Its severity is the one given, else its
    finding's (a channel's severity floor reads it); alerts without one pass every floor. `also`
    names the other issues of a grouped alert. `link` is the dashboard page its message links to,
    as a path ("/monitoring/threats"); without one it links to its issue, else to Alerts."""
    from worker.queue import enqueue  # avoid an import cycle at module load

    sev = severity or (str(finding.severity) if finding else None)
    earlier = None if only_channel else _same_alert(db, kind, title, app, finding, sev)
    if earlier is not None:
        earlier.repeats = (earlier.repeats or 1) + 1
        earlier.last_seen_at = utcnow()
        earlier.message = message
        earlier.seen_at = None  # it happened again: unread, with the new count
        ids = list(earlier.finding_ids or [])
        for f in [finding, *also] if finding else []:
            if f.id not in ids:
                ids.append(f.id)  # the issues it is about now, for the follow-ups and PagerDuty
        earlier.finding_ids = ids
        db.flush()
        return earlier
    alert = Alert(
        kind=kind,
        title=title[:500],
        message=message,
        app_id=app.id if app else None,
        finding_id=finding.id if finding else None,
        finding_ids=[f.id for f in ([finding, *also] if finding else [])],
        severity=sev,
        link=link,
        delivery={},
    )
    db.add(alert)
    db.flush()
    log_event(db, "alert_fired", title, app_id=alert.app_id, data={"alert_id": alert.id})
    payload: dict[str, object] = {"alert_id": alert.id}
    if only_channel:
        payload["only"] = only_channel  # a test of one channel
    enqueue(db, "deliver_alert", payload, max_attempts=3)
    return alert


def _same_alert(
    db: Session,
    kind: str,
    title: str,
    app: App | None,
    finding: Finding | None,
    severity: str | None,
) -> Alert | None:
    """The alert this one repeats: same kind, app and title, fired within the window. Not the
    same issue: two issues with one title (a key on two lines of one file) read as the same alert,
    so they are one."""
    if kind in NEVER_FOLDED or urgent(kind, severity):
        return None
    app_id = app.id if app else None
    return db.scalar(
        select(Alert)
        .where(
            Alert.kind == kind,
            Alert.title == title[:500],
            Alert.app_id.is_(None) if app_id is None else Alert.app_id == app_id,
            Alert.user_id.is_(None),
            Alert.at >= utcnow() - REPEAT_WINDOW,
        )
        .order_by(Alert.id.desc())
        .limit(1)
    )


def is_first_scan(db: Session, scan: Scan | None) -> bool:
    """An app's first scan, which stays quiet. A person's first scan is stored as trigger
    "first"; one started over MCP keeps trigger "mcp" (so the Scans list shows who started it)
    and counts as first when the app has no earlier scan."""
    if scan is None:
        return False
    if scan.trigger == "first":
        return True
    if scan.trigger != "mcp":
        return False
    earlier = db.scalar(
        select(Scan.id).where(Scan.app_id == scan.app_id, Scan.id < scan.id).limit(1)
    )
    return earlier is None


def alerts_from_outcome(
    db: Session, app: App, outcome: "RecordOutcome", scan: Scan | None
) -> list[Alert]:
    on = enabled_kinds(db)
    first_scan = is_first_scan(db, scan)
    words = texts(db)
    out: list[Alert] = []
    grouped: dict[str, list[Finding]] = {kind: [] for kind in GROUPED.values()}
    for f in outcome.new:
        kind = kind_for(f)
        if kind is None or kind not in on or (first_scan and kind != "app_down"):
            continue
        if kind in grouped:
            grouped[kind].append(f)
            continue
        title, message = words.render(kind, app=app.name, issue=f.title, details=alert_body(f))
        out.append(create_alert(db, kind, title, message, app=app, finding=f))
    for kind in GROUPED.values():
        found = grouped[kind]
        if not found:
            continue
        title, message = words.render(
            kind,
            "one" if len(found) == 1 else "many",
            app=app.name,
            count=len(found),
            issue=found[0].title,
            issues="; ".join(f.title for f in found[:5]),
        )
        out.append(
            create_alert(db, kind, title, message, app=app, finding=found[0], also=found[1:])
        )
    if not first_scan:
        back: list[Finding] = []
        for f in outcome.came_back:
            # A repeat outage is the same finding coming back, but it's a "App down" alert.
            kind = "app_down" if f.check_id == "uptime.down" else CAME_BACK
            if f.check_id.startswith(SITE_WATCH_CHECKS):
                kind = "site_hijack"  # its own switch, and a critical one still goes out at once
            if kind not in on:
                continue
            if kind == CAME_BACK:
                back.append(f)
                continue
            title, message = words.render(
                kind, "came_back", app=app.name, issue=f.title, details=alert_body(f)
            )
            out.append(create_alert(db, kind, title, message, app=app, finding=f))
        told = told_back(db, app, utcnow())
        back = [f for f in back if f.id not in told]
        if back:
            out.append(_came_back_alert(db, app, back, words))
    if not first_scan and "issue_worse" in on:
        for f in outcome.worsened:
            if f.severity != "critical":
                continue  # only a rise to critical is worth a message; the rest show in Issues
            title, message = words.render(
                "issue_worse", app=app.name, issue=f.title, details=alert_body(f)
            )
            out.append(create_alert(db, "issue_worse", title, message, app=app, finding=f))
    if "app_up" in on:
        for f in outcome.fixed:
            if f.check_id == "uptime.down":
                title, message = words.render("app_up", app=app.name)
                out.append(create_alert(db, "app_up", title, message, app=app, finding=f))
    return out


def told_back(db: Session, app: App, now: datetime) -> set[int]:
    """The app's issues a came-back alert told about within CAME_BACK_QUIET."""
    rows = db.execute(
        select(Alert.finding_id, Alert.finding_ids).where(
            Alert.kind == CAME_BACK,
            Alert.app_id == app.id,
            Alert.user_id.is_(None),
            Alert.at >= now - CAME_BACK_QUIET,
        )
    )
    return {i for one, many in rows for i in [one, *(many or [])] if i is not None}


_RANK = {str(sev): rank for sev, rank in SEVERITY_RANK.items()}


def _rank(f: Finding) -> int:
    return _RANK.get(str(f.severity), 0)


def _came_back_alert(db: Session, app: App, back: list[Finding], words: Texts) -> Alert:
    """One alert for the issues of one app that came back in one check run, worst first."""
    found = sorted(back, key=_rank, reverse=True)
    first = found[0]
    if len(found) == 1:
        title, message = words.render(
            CAME_BACK, "one", app=app.name, issue=first.title, details=alert_body(first)
        )
        return create_alert(db, CAME_BACK, title, message, app=app, finding=first)
    # Issues that share a title (a key on several lines of one file) are one line with a count.
    titles = Counter(f.title for f in found)
    lines = [t if n == 1 else f"{t} ({n} issues)" for t, n in titles.items()]
    listed = "; ".join(lines[:5])
    if len(lines) > 5:
        listed += f"; and {len(lines) - 5} more"
    title, message = words.render(CAME_BACK, "many", app=app.name, count=len(found), issues=listed)
    return create_alert(db, CAME_BACK, title, message, app=app, finding=first, also=found[1:])


def check_score_drop(db: Session, app: App, scan: Scan) -> Alert | None:
    """After a scan closes: alert when an area's score fell by SCORE_DROP points or more since
    the last finished scan, then keep the new scores for next time. The first scan only keeps."""
    from app.services.summary import app_summary  # summary imports more than alerts may

    now = app_summary(db, app, with_uptime=False)["scores"]
    before = app.score_snapshot or {}
    app.score_snapshot = {k: now.get(k) for k in SCORE_DROP}
    if not before or is_first_scan(db, scan) or "score_dropped" not in enabled_kinds(db):
        return None
    drops = []
    for area, points in SCORE_DROP.items():
        old, new = before.get(area), now.get(area)
        if isinstance(old, int) and isinstance(new, int) and old - new >= points:
            drops.append(f"{AREA_NAME[area]} {old} to {new}")
    if not drops:
        return None
    title, message = texts(db).render("score_dropped", app=app.name, drops="; ".join(drops))
    return create_alert(db, "score_dropped", title, message, app=app)
