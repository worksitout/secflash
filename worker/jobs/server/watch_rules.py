"""Judges one look of the updates and backup watch: host-audit's updates facts and the state the
last look left, in; the new state and the problems that are true now, out. Nothing here reads or
writes anything, so every rule is tested with plain dictionaries.

A problem alerts when it starts, not on every look: the state remembers which ones are true
("alerted"). A part host-audit couldn't read keeps what the last look knew, problems included.
- updates_off: automatic security updates are off, and were on at an earlier look or Verify;
- updates_stale: they are on, but apt's last good run is more than UPDATES_STALE ago;
- updates_waiting: a security update has waited more than WAITING_TOO_LONG since it was first
  seen waiting here (the lists carry no date);
- reboot_waiting: a newer kernel has waited for a reboot more than REBOOT_TOO_LONG;
- backup_old / backup_missing: the last good backup is older than the set hours, or its stamp is
  gone on a box that had one (or whose backups Verify once found on). A box that never had a
  backup is never a problem.
Uses: worker.jobs.server.posture (auto_patches). Used by: worker.jobs.server.watch, tests.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from worker.jobs.server.posture import Facts, auto_patches

UPDATES_STALE = timedelta(days=3)
WAITING_TOO_LONG = timedelta(days=7)
REBOOT_TOO_LONG = timedelta(days=7)
MAX_TRACKED = 400
COUNT_ONLY = "(count only)"  # the key the waiting map uses when only a count is known
CANT_READ = {
    "rpm": "Can't read on this system: SecFlash reads waiting updates on Debian and Ubuntu only.",
    "no_dpkg": "Can't read on this system: it has no dpkg.",
    "no_lists": "Can't read: apt has no security lists on this box yet.",
    "compressed": "Can't read: apt keeps its lists compressed (lz4) on this box.",
}


@dataclass(frozen=True)
class Problem:
    id: str
    topic: str  # the switch on the Alerts page (app.services.alert_topics)
    kind: str  # the alert kind
    severity: str
    text: str  # its words: the variant in app.services.alert_text_defaults
    facts: dict[str, str]  # the placeholders those words use, but the server's name


def _part(facts: dict[str, Any], name: str) -> dict[str, Any] | None:
    part = facts.get(name)
    if not isinstance(part, dict) or "error" in part:
        return None
    return part


def _dict(raw: object) -> dict[str, Any]:
    return raw if isinstance(raw, dict) else {}


def _when(raw: object) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return datetime.fromisoformat(raw)
    except ValueError:
        return None


def days(delta: timedelta) -> str:
    n = max(1, delta.days)
    return f"{n} day{'s' if n != 1 else ''}"


def _auto(
    before: dict[str, Any], facts: dict[str, Any], was_on: bool
) -> tuple[dict[str, Any], list[Problem]] | None:
    part = _part(facts, "unattended")
    if part is None:
        return None
    status, detail, _ = auto_patches(Facts(inside={"unattended": part}))
    seen_on = bool(before.get("seen_on")) or was_on
    problems = []
    if status == "off" and seen_on:
        problems.append(
            Problem(
                "updates_off",
                "updates_off",
                "server_updates",
                "critical",
                "updates_off",
                {"details": detail},
            )
        )
    state = {"status": status, "detail": detail, "seen_on": seen_on or status == "on"}
    return state, problems


def _last_run(
    facts: dict[str, Any], auto_on: bool, now: datetime
) -> tuple[dict[str, Any], list[Problem]] | None:
    part = _part(facts, "last_run")
    if part is None:
        return None
    at = _when(part.get("upgrade_ok_at"))
    log = _dict(part.get("log"))
    stale = auto_on and at is not None and now - at > UPDATES_STALE
    state = {
        "at": at.isoformat() if at else None,
        "stale": stale,
        "log_errors": int(log.get("errors") or 0),
        "lists_at": part.get("lists_ok_at"),
    }
    if not stale or at is None:
        return state, []
    return state, [
        Problem(
            "updates_stale",
            "updates_stale",
            "server_updates",
            "medium",
            "updates_stale",
            {"age": days(now - at)},
        )
    ]


def _pending(
    before: dict[str, Any], facts: dict[str, Any], now: datetime
) -> tuple[dict[str, Any], list[Problem]] | None:
    part = _part(facts, "pending")
    if part is None:
        return None
    if not part.get("readable"):
        why = CANT_READ.get(str(part.get("why")), "Can't read on this system.")
        return {"readable": False, "why": why, "waiting": {}}, []
    count = int(part.get("count") or 0)
    listed = part.get("packages")
    rows = listed if isinstance(listed, list) else None
    names = [str(r.get("name")) for r in rows or [] if isinstance(r, dict) and r.get("name")]
    if rows is None and count:
        names = [COUNT_ONLY]
    earlier = _dict(before.get("waiting"))
    waiting = {n: str(earlier.get(n) or now.isoformat()) for n in names[:MAX_TRACKED]}
    firsts = [w for w in (_when(v) for v in waiting.values()) if w is not None]
    oldest = min(firsts, default=None)
    shown = [n for n in names if n != COUNT_ONLY][:20]
    state = {
        "readable": True,
        "count": count,
        "packages": shown,
        "oldest_since": oldest.isoformat() if oldest and count else None,
        "held": int(part.get("held") or 0),
        "partial": bool(part.get("partial")),
        "waiting": waiting,
    }
    if not count or oldest is None or now - oldest <= WAITING_TOO_LONG:
        return state, []
    return state, [
        Problem(
            "updates_waiting",
            "updates_waiting",
            "server_updates",
            "medium",
            "updates_waiting_one" if count == 1 else "updates_waiting",
            {
                "count": str(count),
                "age": days(now - oldest),
                "packages": ", ".join(shown[:8]) + "." if shown else "",
            },
        )
    ]


def _reboot(
    before: dict[str, Any], facts: dict[str, Any], now: datetime
) -> tuple[dict[str, Any], list[Problem]] | None:
    part = _part(facts, "reboot")
    if part is None:
        return None
    if part.get("reboot_needed") is not True:
        return {"needed": part.get("reboot_needed"), "since": None}, []
    seen = [_when(before.get("since")) or now, _when(part.get("newest_since"))]
    since = min(s for s in seen if s is not None)
    state = {
        "needed": True,
        "since": since.isoformat(),
        "running": str(part.get("running") or "")[:80],
        "newest": str(part.get("newest") or "")[:80],
    }
    if now - since <= REBOOT_TOO_LONG:
        return state, []
    return state, [
        Problem(
            "reboot_waiting",
            "reboot_waiting",
            "server_updates",
            "medium",
            "reboot_waiting",
            {
                "age": days(now - since),
                "running": str(state["running"]),
                "newest": str(state["newest"]),
            },
        )
    ]


def _backup(
    before: dict[str, Any], facts: dict[str, Any], now: datetime, hours: int, was_on: bool
) -> tuple[dict[str, Any], list[Problem]] | None:
    part = _part(facts, "backup")
    if part is None:
        return None
    last = _when(part.get("last_ok"))
    had = bool(before.get("had")) or was_on
    old = hours > 0 and last is not None and now - last > timedelta(hours=hours)
    missing = hours > 0 and last is None and had
    state = {
        "last_ok": last.isoformat() if last else None,
        "had": had or last is not None,
        "old": old,
        "missing": missing,
    }
    if old and last is not None:
        age = now - last
        words = (
            days(age) if age >= timedelta(hours=48) else f"{int(age.total_seconds() // 3600)} hours"
        )
        return state, [
            Problem(
                "backup_old", "backup_stale", "backup_stale", "medium", "backup_old", {"age": words}
            )
        ]
    if missing:
        return state, [
            Problem(
                "backup_missing", "backup_stale", "backup_stale", "medium", "backup_missing", {}
            )
        ]
    return state, []


# The problems each part of the state can raise, to carry them over when the part can't be read.
PART_PROBLEMS = {
    "auto": ("updates_off",),
    "last_run": ("updates_stale",),
    "pending": ("updates_waiting",),
    "reboot": ("reboot_waiting",),
    "backup": ("backup_old", "backup_missing"),
}


def judge(
    before: dict[str, Any],
    facts: dict[str, Any],
    now: datetime,
    *,
    backup_hours: int,
    auto_was_on: bool = False,
    backup_was_on: bool = False,
) -> tuple[dict[str, Any], list[Problem]]:
    """The new state and every problem that is true now. state["alerted"] lists their ids, with
    those of parts that couldn't be read carried over from `before`."""

    def old(name: str) -> dict[str, Any]:
        part = before.get(name)
        return dict(part) if isinstance(part, dict) else {}

    auto = _auto(old("auto"), facts, auto_was_on)
    auto_on = (auto[0] if auto else old("auto")).get("status") == "on"
    results = {
        "auto": auto,
        "last_run": _last_run(facts, auto_on, now),
        "pending": _pending(old("pending"), facts, now),
        "reboot": _reboot(old("reboot"), facts, now),
        "backup": _backup(old("backup"), facts, now, backup_hours, backup_was_on),
    }
    was = set(before.get("alerted") or [])
    state: dict[str, Any] = {"checked_at": now.isoformat()}
    problems: list[Problem] = []
    alerted: set[str] = set()
    for name, result in results.items():
        if result is None:  # not read this time: what the last look knew stands
            state[name] = {**old(name), "unread": True}
            alerted |= was & set(PART_PROBLEMS[name])
            continue
        state[name] = result[0]
        problems += result[1]
        alerted |= {p.id for p in result[1]}
    state["alerted"] = sorted(alerted)
    return state, problems
