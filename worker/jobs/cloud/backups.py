"""Backup checks the providers share: a machine with backups off, and a machine whose only copy is
a snapshot that has grown old. Also reading a provider's timestamps. The caller passes each
check_id, so every provider keeps its own ids and codes.

Uses: worker.jobs.cloud.base. Used by: worker.jobs.cloud (hetzner, digitalocean, supabase).
"""

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs.cloud.base import finding

OLD_SNAPSHOT_DAYS = 30


def newest(stamps: Iterable[Any]) -> datetime | None:
    """The latest of some ISO timestamps, skipping any that can't be read."""
    times: list[datetime] = []
    for stamp in stamps:
        try:
            when = datetime.fromisoformat(str(stamp))
        except ValueError:
            continue
        times.append(when if when.tzinfo else when.replace(tzinfo=UTC))
    return max(times, default=None)


def days_since(when: datetime) -> int:
    return (datetime.now(UTC) - when).days


def backups_off(check_id: str, kind: str, name: str, place: str, where: str) -> FindingIn:
    return finding(
        check_id,
        Severity.medium,
        f"{kind} {name} has backups off",
        place,
        "If it's deleted, breaks or gets locked by ransomware, there's no copy to bring back.",
        f"Turn on backups for it {where}.",
    )


def old_snapshot(
    check_id: str, kind: str, name: str, place: str, stamps: Iterable[Any]
) -> list[FindingIn]:
    """For a machine with backups off: its newest snapshot, when that's older than the limit. No
    snapshot at all is already said by backups off."""
    latest = newest(stamps)
    if latest is None or days_since(latest) <= OLD_SNAPSHOT_DAYS:
        return []
    days = days_since(latest)
    return [
        finding(
            check_id,
            Severity.info,
            f"{kind} {name}: newest snapshot is {days} days old",
            place,
            "Backups are off, so this snapshot is the only copy. Bringing it back loses "
            "everything since.",
            "Take a new snapshot, or turn on backups so copies are made by themselves.",
            {"days_old": days},
        )
    ]
