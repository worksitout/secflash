"""host-audit's log watch: what the new lines of auth.log (Red Hat: secure) and the new records of
wtmp and btmp say about SSH logins, as counts and addresses only. Each part is a map of item to
facts, like the host watch's, for the worker to compare with what it has seen before. A log line,
a user name or a record never leaves: only how many, when, and from which address.

The thresholds, each one set so a normal day stays quiet:
- BURST failed logins from one address inside WINDOW: a person mistyping stops long before.
- SPRAY_NAMES different user names from one address inside WINDOW: nobody has that many accounts.
- AFTER_TRIES failed logins, never an hour apart and with no login in between, then a login
  from the same address.
A box with no auth.log and no wtmp that sshd writes can't be read: that is said, never guessed.

A root login from a new address is the worst case only when the key is new too (or there was no
key): a home or mobile connection changes its address often, and the same key logging in from
the new one is the normal case. The fingerprints of keys root logged in with are remembered
(MAX_KEYS of them), and a login with one of those is reported apart, at a lower level.

Uses: logread, logins, watch (Unreadable), ipaddress, zoneinfo. Used by: events.py, tests.
"""

import ipaddress
import os
from datetime import UTC, datetime, tzinfo
from pathlib import Path, PurePosixPath
from typing import Any
from zoneinfo import ZoneInfo

import logins
import logread
from logins import Login
from watch import Items, Unreadable

AUTH_LOGS = ("var/log/auth.log", "var/log/secure")
WTMP, BTMP = "var/log/wtmp", "var/log/btmp"
# Debian 13 keeps logins in this database instead of wtmp; reading it isn't built.
WTMPDB = "var/lib/wtmpdb"
LOCALTIME = "etc/localtime"

WINDOW = 600  # seconds
BURST = 20
SPRAY_NAMES = 10
AFTER_TRIES = 10
FORGET = 3600  # failed logins this long before a login no longer count towards it
MAX_TRACKED = 300  # addresses whose failed logins are remembered between looks
V6_NETWORK = 64  # one home or office: its machines change the rest of the address every day
MAX_KEYS = 50  # root key fingerprints remembered between looks
SERVICE = "ssh"
# Read after "Can't read logins on this box: " and closed with a full stop by the page.
NO_LOGINS = (
    "no /var/log/auth.log, and sshd doesn't write wtmp here. Installing rsyslog adds auth.log"
)


def _zone(host: Path) -> tzinfo:
    """The box's own time zone, for auth.log lines that don't carry one. /etc/localtime is a
    link to /usr/share/zoneinfo/...: it is followed inside the host root, not this container's."""
    path = host / LOCALTIME
    try:
        if path.is_symlink():
            target = PurePosixPath(os.readlink(path))
            inside = target.parts[1:] if target.is_absolute() else ("etc", *target.parts)
            path = host.joinpath(*inside)
        with path.open("rb") as fh:
            return ZoneInfo.from_file(fh)
    except (OSError, ValueError):
        return UTC


def _read(
    host: Path, marks: dict[str, Any], now: float
) -> tuple[list[Login], list[Login], list[str]]:
    """(the logins to count, every login that got in, the files that were cut). Moves `marks`.
    auth.log is counted when it is there, else wtmp and btmp; wtmp always adds who got in."""
    cut: list[str] = []

    def new(rel: str, record: int = 0) -> bytes | None:
        got = logread.read_new(host / rel, marks.get(rel), now, record)
        if got is None:
            return None
        marks[rel] = got.mark
        if got.cut:
            cut.append(f"/{rel}")
        return got.data

    layout = logins.utmp_format()
    auth = next((data for rel in AUTH_LOGS if (data := new(rel)) is not None), None)
    wtmp, btmp = new(WTMP, layout.size), new(BTMP, layout.size)
    if auth is None and (wtmp is None or (host / WTMPDB).exists()):
        raise Unreadable(NO_LOGINS)
    got_in = logins.from_utmp(wtmp or b"", True, layout)
    if auth is None:
        return got_in + logins.from_utmp(btmp or b"", False, layout), got_in, cut
    counted = logins.from_sshd(auth.decode("utf-8", errors="replace"), _zone(host), now)
    return counted, got_in + [seen for seen in counted if seen.ok], cut


def _busiest(tries: list[Login]) -> list[Login]:
    """The most failed logins of one address inside WINDOW (tries are in time order)."""
    best, start = (0, 0), 0
    for end, last in enumerate(tries):
        while last.at - tries[start].at > WINDOW:
            start += 1
        if end + 1 - start > best[1] - best[0]:
            best = (start, end + 1)
    return tries[best[0] : best[1]]


def _guessing(failed: list[Login]) -> tuple[Items, Items]:
    """(the worst burst, the worst spray): one item each at most, so an open SSH port that is
    guessed at all day makes one detection and not one per address."""
    by_address: dict[str, list[Login]] = {}
    for login in failed:
        by_address.setdefault(login.address, []).append(login)
    bursts: list[dict[str, Any]] = []
    sprays: list[dict[str, Any]] = []
    for address, tries in by_address.items():
        worst = _busiest(tries)
        names = len({login.user for login in worst})
        facts = {"address": address, "count": len(worst), "minutes": WINDOW // 60}
        if names >= SPRAY_NAMES:
            sprays.append({**facts, "names": names})
        elif len(worst) >= BURST:
            bursts.append(facts)
    return _worst(bursts), _worst(sprays)


def _worst(found: list[dict[str, Any]]) -> Items:
    top = max(found, key=lambda facts: facts["count"], default=None)
    return {SERVICE: top} if top else {}


def _at(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%d %H:%M UTC")


def _network(address: str) -> str:
    ip = ipaddress.ip_address(address)
    if ip.version == 4:
        return address
    return str(ipaddress.ip_network(f"{address}/{V6_NETWORK}", strict=False))


def _got_in(accepted: list[Login], keys: list[str]) -> tuple[Items, Items, Items, list[str]]:
    """(addresses someone logged in from, addresses root logged in from with no key or a key not
    seen before, addresses root logged in from with a key it used before, the keys to remember).
    A root login is only in one of the root parts, so one login is one detection."""
    everyone: Items = {}
    root: Items = {}
    root_known: Items = {}
    keys = list(keys)
    for login in sorted(accepted, key=lambda seen: seen.at):
        known = bool(login.key) and login.key in keys
        items = (root_known if known else root) if login.root else everyone
        key = _network(login.address)
        how = login.how or items.get(key, {}).get("how", "")
        items[key] = {"address": login.address, "how": how, "at": _at(login.at)}
        if login.root and login.key and not known:
            keys.append(login.key)
    for key in root:  # the same address with a new key and a known one: the new key is the news
        root_known.pop(key, None)
    return everyone, root, root_known, keys[-MAX_KEYS:]


def _after_tries(
    counted: list[Login], tried: dict[str, list[float]], now: float
) -> tuple[Items, dict[str, list[float]]]:
    """Logins that came after AFTER_TRIES failed ones from the same address, and the addresses'
    failed logins to remember: address -> [how many, when the last one was]."""
    tried = {a: list(v) for a, v in tried.items() if now - v[1] <= FORGET}
    items: Items = {}
    for login in counted:
        count, last = tried.get(login.address, [0, login.at])
        if login.at - last > FORGET:
            count = 0
        if not login.ok:
            tried[login.address] = [count + 1, login.at]
            continue
        if count >= AFTER_TRIES:
            facts = {"address": login.address, "count": int(count), "how": login.how}
            items[login.address] = {**facts, "at": _at(login.at)}
        tried.pop(login.address, None)  # a login ends the run: mistyping now and then never adds up
    busiest = sorted(tried.items(), key=lambda row: -row[1][0])[:MAX_TRACKED]
    return items, dict(busiest)


def collect(host: Path, memory: dict[str, Any], now: float) -> tuple[dict[str, Items], Any]:
    """(the parts, what to hand back at the next look). Raises Unreadable, with the old memory
    untouched, when this box's logins can't be read."""
    marks = dict(memory.get("marks") or {})
    counted, accepted, cut = _read(host, marks, now)
    counted.sort(key=lambda login: login.at)
    burst, spray = _guessing([login for login in counted if not login.ok])
    everyone, root, root_known, keys = _got_in(accepted, memory.get("root_keys") or [])
    after, tried = _after_tries(counted, memory.get("tried") or {}, now)
    parts = {
        "login_burst": burst,
        "login_spray": spray,
        "logins": everyone,
        "root_logins": root,
        "root_logins_known_key": root_known,
        "login_after_burst": after,
        "log_shrunk": dict.fromkeys(cut, ""),
    }
    return parts, {"marks": marks, "tried": tried, "root_keys": keys}
