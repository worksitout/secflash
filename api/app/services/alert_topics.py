"""What to alert on, as the Alerts page shows it: groups (Uptime, Threats, Server...) of topics,
each one a switch, a few with a number (disk, memory and processor percent, how slow an app may
answer, days before a certificate or a domain expires). Most topics are one alert kind. Two kinds
are split in parts that switch on their own: server_health (disk, memory, processor),
server_updates (turned off, stopped running, updates waiting, reboot waiting) and
threat_affects_you (exploited in the wild, critical, other holes in a library, other holes in
server software).
Stored as: alerts_enabled (the kinds that are on, as before), alerts_parts_off (the parts that are
off), alerts_parts_on (the parts that start off, OPT_IN, and were switched on) and one setting per
number. A kind is on when any of its topics is. A part added later goes in OPT_IN, so it is off
on a new install and on one that saved its switches before the part existed. defaults() is
what a new install has; reset() empties the settings so the list reads as never saved.

Uses: app.services (alerts, settings). Used by: app.routes.alerts, worker.jobs (server.health,
server.watch, server.audit, slow, threats.notify, tls, uptime), app.services.newer_images.
"""

from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.services.alerts import ALL_KINDS, DEFAULT_OFF, enabled_kinds, save_enabled_kinds
from app.services.settings import get_setting, set_setting

ENABLED_KEY = "alerts_enabled"  # app.services.alerts.enabled_kinds reads it
PARTS_OFF_KEY = "alerts_parts_off"
PARTS_ON_KEY = "alerts_parts_on"


@dataclass(frozen=True)
class Number:
    key: str  # the setting it is stored in
    default: int
    low: int
    high: int
    before: str  # the words around the field: "at" [90] "%"
    after: str


@dataclass(frozen=True)
class Topic:
    id: str  # the alert kind, or the name of a part of one
    kind: str
    label: str
    number: Number | None = None

    @property
    def is_part(self) -> bool:
        return self.id != self.kind


DISK = Number("alert_disk_pct", 90, 50, 99, "at", "% full")
MEMORY = Number("alert_memory_pct", 90, 50, 99, "at", "% used")
CERT_DAYS = Number("alert_cert_days", 14, 1, 60, "within", "days")
DOMAIN_DAYS = Number("alert_domain_days", 30, 1, 90, "within", "days")
# Share of the processors the 15-minute load average fills (worker.jobs.server.machine).
CPU = Number("alert_cpu_pct", 90, 50, 99, "at", "% for 15 minutes")
# Gatus gives up on an answer after 10 seconds (that is "down"), so the top stays under it.
SLOW_MS = Number("alert_slow_ms", 2000, 300, 9000, "over", "ms")
NUMBERS = {n.key: n for n in (DISK, MEMORY, CPU, SLOW_MS, CERT_DAYS, DOMAIN_DAYS)}


def _t(kind: str, label: str, number: Number | None = None, part: str = "") -> Topic:
    return Topic(part or kind, kind, label, number)


GROUPS: list[tuple[str, str, list[Topic]]] = [
    (
        "uptime",
        "Uptime",
        [
            _t("app_down", "App down"),
            _t("app_up", "App back up"),
            _t("app_slow", "App is slow", SLOW_MS),
            _t("server_down", "Server down"),
            _t("server_up", "Server back up"),
            _t("heartbeat_missed", "Heartbeat missed or failed"),
            _t("heartbeat_back", "Heartbeat back"),
        ],
    ),
    (
        "break_in",
        "Keys and break-ins",
        [
            _t("new_leak", "Leaked key"),
            _t("detection", "Detection on the box"),
            _t("site_hijack", "Site looks hijacked or defaced"),
        ],
    ),
    (
        "issues",
        "Issues",
        [
            _t("new_critical", "New critical issue"),
            _t("new_medium", "New medium issue"),
            _t("issue_worse", "Issue got worse"),
            _t("issue_came_back", "Issue came back"),
            _t("score_dropped", "Score dropped"),
        ],
    ),
    (
        "threats",
        "Threats",
        [
            _t(
                "threat_affects_you",
                "Attacked in the wild and you run it",
                part="threat_exploited",
            ),
            _t("threat_affects_you", "Critical hole in something you run", part="threat_critical"),
            _t("threat_affects_you", "New hole in a library you use", part="threat_other"),
            _t("threat_affects_you", "New hole in server software", part="threat_server"),
        ],
    ),
    (
        "server",
        "Server",
        [
            _t("server_health", "Disk filling up", DISK, part="server_disk"),
            _t("server_health", "Memory running out", MEMORY, part="server_memory"),
            _t("server_health", "CPU load", CPU, part="server_cpu"),
            _t("server_new_issue", "New server issue"),
            _t("server_updates", "Automatic security updates turned off", part="updates_off"),
            _t("server_updates", "Automatic updates stopped running", part="updates_stale"),
            _t("server_updates", "Security updates waiting over 7 days", part="updates_waiting"),
            _t("server_updates", "Reboot waiting over 7 days", part="reboot_waiting"),
            _t("backup_stale", "Backup too old or missing"),
            _t("image_update", "Newer container image"),
        ],
    ),
    (
        "expiry",
        "Expiry",
        [
            _t("ssl_expiring", "Certificate problem", CERT_DAYS),
            _t("domain_expiring", "Domain expiring", DOMAIN_DAYS),
        ],
    ),
    (
        "changes",
        "Changes",
        [
            _t("new_script", "New third-party script"),
            _t("new_subdomain", "New subdomain"),
            _t("app_changed", "App changed"),
            _t("cloud_changed", "Hosting setting changed"),
            _t("cloud_new_issue", "New cloud issue"),
        ],
    ),
    (
        "secflash",
        "SecFlash itself",
        [
            _t("mcp_approval", "MCP approval waiting"),
            _t("github_sync_paused", "GitHub issues or reviews paused"),
        ],
    ),
]
TOPICS = {t.id: t for _, _, topics in GROUPS for t in topics}
PARTS = {t.id for t in TOPICS.values() if t.is_part}
# Parts that are off until someone ticks them, whatever was saved before they existed.
OPT_IN = frozenset({"server_cpu", "threat_other", "threat_server"})


class TopicsInvalid(ValueError):
    """A save the page can't make; the message says why."""


def _listed(db: Session, key: str) -> set[str]:
    return {p.strip() for p in get_setting(db, key).split(",") if p.strip() in PARTS}


def _parts_off(db: Session) -> set[str]:
    """The parts that are off: the ones switched off, and the OPT_IN ones nobody switched on."""
    return (_listed(db, PARTS_OFF_KEY) - OPT_IN) | (OPT_IN - _listed(db, PARTS_ON_KEY))


def topics_on(db: Session) -> set[str]:
    """The topics that are on: its kind is on, and for a part, the part isn't switched off. A
    kind that is on with every part off (switched back on elsewhere, like over MCP) counts as its
    parts on, but for the OPT_IN ones: the kind's switch never reads on while nothing can alert."""
    kinds, off = enabled_kinds(db), _parts_off(db)
    on = {t.id for t in TOPICS.values() if t.kind in kinds and t.id not in off}
    for kind in {TOPICS[p].kind for p in PARTS} & kinds:
        parts = {p for p in PARTS if TOPICS[p].kind == kind}
        if not parts & on:
            on |= parts - OPT_IN
    return on


def defaults() -> tuple[set[str], dict[str, int]]:
    """What a new install has: the topics that are on (all but the DEFAULT_OFF kinds and the
    OPT_IN parts) and every number's default. reset() goes back to it."""
    on = {t.id for t in TOPICS.values() if t.kind not in DEFAULT_OFF and t.id not in OPT_IN}
    return on, {n.key: n.default for n in NUMBERS.values()}


def reset(db: Session) -> None:
    """Back to what a new install has: the settings behind this list are emptied, so it reads
    as never saved (defaults()). Channels and their rules are not touched."""
    for key in (ENABLED_KEY, PARTS_OFF_KEY, PARTS_ON_KEY, *NUMBERS):
        set_setting(db, key, "")


def number(db: Session, n: Number) -> int:
    """The saved number, or its default when nothing (or nothing usable) is saved."""
    raw = get_setting(db, n.key)
    return int(raw) if raw.isdigit() and n.low <= int(raw) <= n.high else n.default


def overview(db: Session) -> dict[str, Any]:
    """The groups with each topic's state, for the Alerts page."""
    on, default_on = topics_on(db), defaults()[0]

    def row(t: Topic) -> dict[str, Any]:
        n = t.number
        return {
            "id": t.id,
            "label": t.label,
            "on": t.id in on,
            "default_on": t.id in default_on,
            "number": None
            if n is None
            else {
                "key": n.key,
                "value": number(db, n),
                "default": n.default,
                "low": n.low,
                "high": n.high,
                "before": n.before,
                "after": n.after,
            },
        }

    return {
        "groups": [
            {"id": gid, "label": label, "topics": [row(t) for t in topics]}
            for gid, label, topics in GROUPS
        ]
    }


def save(db: Session, on: set[str], numbers: dict[str, int]) -> None:
    """Store which topics are on and the numbers. Raises TopicsInvalid for a topic or number that
    doesn't exist, or a number outside its range."""
    unknown = sorted(on - set(TOPICS))
    if unknown:
        raise TopicsInvalid(f"Unknown alert topics {unknown}.")
    for key, value in numbers.items():
        n = NUMBERS.get(key)
        if n is None:
            raise TopicsInvalid(f"Unknown number {key}.")
        if not n.low <= value <= n.high:
            raise TopicsInvalid(f"{key} is a whole number from {n.low} to {n.high}.")
    # Kinds no topic shows (none today) keep their state.
    shown = {t.kind for t in TOPICS.values()}
    kinds = (enabled_kinds(db) - shown) | {TOPICS[t].kind for t in on}
    save_enabled_kinds(db, kinds & set(ALL_KINDS))
    set_setting(db, PARTS_OFF_KEY, ",".join(sorted(PARTS - OPT_IN - on)))
    set_setting(db, PARTS_ON_KEY, ",".join(sorted(OPT_IN & on)))
    for key, value in numbers.items():
        set_setting(db, key, str(value))
