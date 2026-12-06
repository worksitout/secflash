"""Turns new sshd lines of auth.log and new records of wtmp and btmp into logins: when, from which
address, whether it got in, whether it was root, how, and for a key login the key's public
fingerprint (sshd logs it; it names the key and opens nothing). The user name of a failed login
is kept only in memory to count how many different ones one address tried; it can be a password
typed in the wrong box, so it never leaves this module's callers. No line or record is kept.

Uses: re, struct, ipaddress, datetime. Used by: logwatch.py, tests/test_log_watch_read.py.
"""

import ipaddress
import platform
import re
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, tzinfo

MAX_KEY = 100
MAX_LOGINS = 50_000  # per source and look; a flood past that only adds to counts already huge
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
# "Nov 10 12:00:01" (no year, the box's own time) or "2026-11-10T12:00:01.123456+00:00".
_LINE = re.compile(
    r"(?P<when>[A-Z][a-z]{2} [ \d]\d [\d:]{8}|\d{4}-\d\d-\d\dT\S+) \S+ "
    r"sshd(?:-session)?\[\d+\]: (?P<said>.*)"
)
# The address and port are read from the end of the line: sshd writes them there itself, so a
# user name made to look like "x from 10.0.0.1 port 1" can't move the blame.
_FROM = r"from (?P<address>\S+) port (?P<port>\d+)"
_PEER = r"(?P<address>\S+) port (?P<port>\d+) \[preauth\]"
# What sshd says, by kind. "unknown" and "left" are one try each unless a "failed" line for the
# same connection says so too (from_sshd counts a connection's tries once).
SAID: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "accepted",
        re.compile(
            rf"Accepted (?P<how>\S+) for (?P<user>\S+) {_FROM}(?: ssh2(?:: (?P<key>\S+ \S+))?.*)?"
        ),
    ),
    ("failed", re.compile(rf"Failed \S+ for (?:invalid user )?(?P<user>.*) {_FROM}(?: ssh2)?")),
    ("unknown", re.compile(rf"Invalid user (?P<user>.*) {_FROM}")),
    (
        "left",
        re.compile(
            r"(?:Connection closed by|Disconnected from) (?:authenticating|invalid) user "
            rf"(?P<user>.*) {_PEER}"
        ),
    ),
)
HOW = {
    "publickey": " with a key",
    "password": " with a password",
    "keyboard-interactive": " with a password",
}

# One utmp record: type, pid, line, id, user, host, exit, session, seconds, microseconds, address.
# glibc writes 384 bytes on most machines and 400 where the time fields are 64 bits wide.
UTMP = struct.Struct("<hxxi32s4s32s256shhiii16s20x")
UTMP_WIDE = struct.Struct("<hxxi32s4s32s256shhqqq16s24x")
UTMP_USED = (0, 4, 9, 11)  # type, user, seconds, address
WIDE_MACHINES = ("aarch64", "arm64", "riscv64")
LOGIN_PROCESS, USER_PROCESS = 6, 7


@dataclass(frozen=True)
class Login:
    at: float  # seconds since 1970
    address: str
    ok: bool
    root: bool = False
    how: str = ""  # " with a key", " with a password" or unknown
    user: str = ""  # a failed login's user name: counted, never written anywhere
    key: str = ""  # a key login's public fingerprint, "ED25519 SHA256:..."


def utmp_format(machine: str | None = None) -> struct.Struct:
    return UTMP_WIDE if (machine or platform.machine()) in WIDE_MACHINES else UTMP


def _address(text: str) -> str | None:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def _when(text: str, zone: tzinfo, now: float) -> float:
    """A line's time. One that can't be read counts as now."""
    try:
        if text[0].isdigit():
            parsed = datetime.fromisoformat(text)
            return (parsed if parsed.tzinfo else parsed.replace(tzinfo=zone)).timestamp()
        today = datetime.fromtimestamp(now, zone)
        hour, minute, second = (int(n) for n in text[7:].split(":"))
        month, day = MONTHS.index(text[:3]) + 1, int(text[4:6])
        parsed = datetime(today.year, month, day, hour, minute, second, tzinfo=zone)
        if parsed > today + timedelta(days=1):  # a December line read in January
            parsed = parsed.replace(year=today.year - 1)
        return parsed.timestamp()
    except ValueError:
        return now


def _said(text: str) -> tuple[str, re.Match[str]] | None:
    for kind, pattern in SAID:
        said = pattern.fullmatch(text)
        if said:
            return kind, said
    return None


def from_sshd(text: str, zone: tzinfo, now: float) -> list[Login]:
    """The logins in new auth.log lines. A connection that says "Invalid user", then "Failed
    password", then closes is counted by its failed lines, not three times."""
    out: list[Login] = []
    owed: dict[tuple[str, str], bool] = {}  # connection -> a failed line for it is already counted
    for line in text.splitlines():
        found = _LINE.match(line)
        known = _said(found["said"]) if found and len(out) < MAX_LOGINS else None
        if not found or not known:
            continue
        kind, said = known
        address = _address(said["address"])
        if address is None:
            continue
        at = _when(found["when"], zone, now)
        if kind == "accepted":
            how = HOW.get(said["how"], "")
            key = (said["key"] or "")[:MAX_KEY]
            out.append(Login(at, address, True, said["user"] == "root", how, key=key))
            continue
        connection = (address, said["port"])
        counted = owed.get(connection)
        if (kind == "failed" and counted) or (kind == "left" and counted is not None):
            owed[connection] = False
            continue
        owed[connection] = kind == "unknown"
        out.append(Login(at, address, False, user=said["user"]))
    return out


def _utmp_address(raw: bytes) -> str | None:
    if not any(raw):
        return None  # a login at the console
    return _address(str(ipaddress.ip_address(raw if any(raw[4:]) else raw[:4])))


def from_utmp(data: bytes, ok: bool, layout: struct.Struct) -> list[Login]:
    """The logins in new wtmp records (ok) or the failed ones in new btmp records."""
    wanted = (USER_PROCESS,) if ok else (LOGIN_PROCESS, USER_PROCESS)
    out: list[Login] = []
    for record in layout.iter_unpack(data[: len(data) - len(data) % layout.size]):
        kind, user, seconds, raw = (record[i] for i in UTMP_USED)
        address = _utmp_address(raw) if kind in wanted else None
        if address is None or len(out) >= MAX_LOGINS:
            continue
        name = user.rstrip(b"\0").decode("utf-8", errors="replace")
        root, failed_as = ok and name == "root", "" if ok else name
        out.append(Login(float(seconds), address, ok, root, user=failed_as))
    return out
