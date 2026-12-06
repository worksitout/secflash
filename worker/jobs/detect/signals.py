"""The rule table for what host-audit's events look reports (infra/host-audit/events.py): one row
per part, with its check_id (which gives the SF-DET code and the ATT&CK technique), severity,
which watch saw it, the words of its title and detail, and how long an item that went away is
remembered, so the same thing coming back isn't new. To add a rule, add a row here, its code in
core.codes.detections_events and the part in host-audit.

The numbers behind each rule (how many failed logins, how long a core is pinned) sit next to the
reading, in infra/host-audit (logwatch.py, procs.py, traffic.py). Critical is kept for the two
that never wait for quiet hours: a root login from an address with no root login on record (with
no key, or a key root never used here; with a key it used before it is medium), and a login
after a run of failed ones from the same address.

Uses: the standard library. Used by: worker.jobs.detect (compare, rules).
"""

from dataclasses import dataclass
from datetime import timedelta
from typing import Any

CRITICAL, MEDIUM, INFO = "critical", "medium", "info"
LOG, HOST = "log", "host"
DAY = timedelta(days=1)
MAX_FACT = 120


@dataclass(frozen=True)
class Signal:
    check_id: str
    severity: str
    watch: str
    # Filled with the item's facts from host-audit; {key} is the item itself.
    title: str
    detail: str
    # What the row shows as the thing it is about.
    item: str = "{key}"
    # None: every time it shows up again is a new detection.
    remember: timedelta | None = None


SIGNALS: dict[str, Signal] = {
    "login_burst": Signal(
        "detect.login.burst",
        INFO,
        LOG,
        "Many failed SSH logins from {address}",
        "{count} failed logins in {minutes} minutes. Other addresses doing the same in the next "
        "day are not listed one by one.",
        item="{address}",
        remember=DAY,
    ),
    "login_spray": Signal(
        "detect.login.spray",
        INFO,
        LOG,
        "SSH logins tried for many user names from {address}",
        "{count} failed logins for {names} different user names in {minutes} minutes. Other "
        "addresses doing the same in the next day are not listed one by one.",
        item="{address}",
        remember=DAY,
    ),
    "logins": Signal(
        "detect.login.new_address",
        MEDIUM,
        LOG,
        "SSH login from a new address: {address}",
        "Someone logged in{how} at {at}. No login from this address is on record.",
        item="{address}",
        remember=90 * DAY,
    ),
    "root_logins": Signal(
        "detect.login.root",
        CRITICAL,
        LOG,
        "Root logged in over SSH from {address}",
        "Root logged in{how} at {at}. No root login from this address is on record, and not with "
        "a key that logged in here before.",
        item="{address}",
        remember=90 * DAY,
    ),
    "root_logins_known_key": Signal(
        "detect.login.root_known_key",
        MEDIUM,
        LOG,
        "Root logged in over SSH from a new address: {address}",
        "Root logged in at {at} with a key that has logged in here before. No root login from "
        "this address is on record.",
        item="{address}",
        remember=90 * DAY,
    ),
    "login_after_burst": Signal(
        "detect.login.after_burst",
        CRITICAL,
        LOG,
        "SSH login from {address} after {count} failed tries",
        "Someone logged in{how} at {at}, after {count} failed logins from the same address.",
        item="{address}",
    ),
    "log_shrunk": Signal(
        "detect.log.shrunk",
        MEDIUM,
        LOG,
        "Log file got shorter: {key}",
        "It is shorter than at the last look or was replaced, and no rotated copy sits next to it.",
    ),
    "cpu": Signal(
        "detect.cpu.pinned",
        MEDIUM,
        HOST,
        "{name} is pinning the CPU {where}",
        "It has used {cpu}% of one core or more for {minutes} minutes, and wasn't seen doing "
        "that before.",
        remember=30 * DAY,
    ),
    "sent": Signal(
        "detect.sent.spike",
        INFO,
        HOST,
        "Far more data sent than usual",
        "The box sent {mb} MB in {minutes} minutes. Its busiest {minutes} minutes in the last "
        "{days} days sent {usual_mb} MB.",
        item="bytes sent",
        remember=DAY,
    ),
    "outbound": Signal(
        "detect.outbound.new",
        INFO,
        HOST,
        "New long-lived connection to {address} port {port}",
        "A connection from {place} has been open for {minutes} minutes. Nothing here kept one "
        "open to that network before.",
        remember=90 * DAY,
    ),
    "outbound_ssh": Signal(
        "detect.outbound.ssh",
        INFO,
        HOST,
        "New outbound SSH connection to {address}",
        "An SSH connection from {place} has been open for {minutes} minutes. Nothing here kept "
        "one open to that network before.",
        remember=90 * DAY,
    ),
}


class _Facts(dict[str, Any]):
    """An item's facts for the words above. A fact host-audit didn't send reads as "?"."""

    def __missing__(self, name: str) -> str:
        return "?"


def words(signal: Signal, key: str, value: Any) -> tuple[str, str, str]:
    """(title, detail, item) of one item a look reported."""
    given = value if isinstance(value, dict) else {}
    facts = _Facts({name: str(fact)[:MAX_FACT] for name, fact in given.items()}, key=key)
    return (
        signal.title.format_map(facts),
        signal.detail.format_map(facts),
        signal.item.format_map(facts),
    )
