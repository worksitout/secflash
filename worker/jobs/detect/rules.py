"""Turns one change the host watch saw into a detection: its check_id (which gives the SF-DET code
and the ATT&CK technique), severity, a title and what it was and is now, in plain words. Critical
is kept for the four that never wait for quiet hours (app.services.channel_rules): a new SSH key,
an account with root's user ID, changed sudo rules and a preloaded library.

`location` is the item in the state it is in now: what Mark as expected remembers, so the same key,
port or file content coming back stays quiet and a different change to the same file doesn't.

What the events look reports (logins, a pinned CPU, bytes sent, connections) has no function
here: its rules are the rows of worker.jobs.detect.signals (two more critical ones among them),
and its location is the item alone, so a mark holds whatever the count is next time.

Uses: worker.jobs.detect (compare, signals). Used by: worker.jobs.detect.run.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass

from worker.jobs.detect.compare import Seen
from worker.jobs.detect.signals import CRITICAL, HOST, INFO, MEDIUM, SIGNALS, Signal, words

NO_LOGIN = ("nologin", "false", "sync")
LINK = "-> "
ACCOUNT_WORDS = {"uid": "User ID", "shell": "Shell", "password": "Password"}
# part: (check_id, severity, what one file is called)
FILES = {
    "sudoers": ("detect.sudoers", CRITICAL, "sudo rules file"),
    "pam": ("detect.pam", MEDIUM, "PAM file"),
    "cron": ("detect.cron", MEDIUM, "cron file"),
}


@dataclass(frozen=True)
class Found:
    check_id: str
    severity: str
    title: str
    detail: str
    item: str
    location: str
    watch: str = HOST


def _location(seen: Seen) -> str:
    if seen.new in ("", None):
        return seen.item
    value = seen.new if isinstance(seen.new, str) else json.dumps(seen.new, sort_keys=True)
    return f"{seen.item} = {value}"


def _found(seen: Seen, check_id: str, severity: str, title: str, detail: str) -> Found:
    return Found(check_id, severity, title, detail, seen.item, _location(seen))


def _ssh_key(seen: Seen) -> Found | None:
    if seen.old is not None:
        return None
    user, _, fingerprint = seen.item.partition(" ")
    detail = f"A {seen.new} key with the fingerprint {fingerprint} can now log in as {user}."
    return _found(seen, "detect.ssh_key", CRITICAL, f"New SSH key for {user}", detail)


def _can_log_in(account: dict[str, str]) -> bool:
    return not account.get("shell", "").rsplit("/", 1)[-1].startswith(NO_LOGIN)


def _account(seen: Seen) -> Found | None:
    name, now = seen.item, dict(seen.new)
    is_root_twin = now.get("uid") == "0" and name != "root"
    facts = ", ".join(f"{word.lower()} {now.get(key, '?')}" for key, word in ACCOUNT_WORDS.items())
    if seen.old is None:
        if is_root_twin:
            title = f"New account {name} has root's user ID"
            return _found(seen, "detect.account.uid0", CRITICAL, title, f"It has {facts}.")
        severity = MEDIUM if _can_log_in(now) else INFO
        return _found(
            seen, "detect.account.new", severity, f"New account {name}", f"It has {facts}."
        )
    was = dict(seen.old)
    moved = [
        f"{word} was {was.get(key, '?')}, now {now.get(key, '?')}."
        for key, word in ACCOUNT_WORDS.items()
        if was.get(key) != now.get(key)
    ]
    if is_root_twin and was.get("uid") != "0":
        title = f"Account {name} now has root's user ID"
        return _found(seen, "detect.account.uid0", CRITICAL, title, " ".join(moved))
    return _found(
        seen, "detect.account.changed", MEDIUM, f"Account {name} changed", " ".join(moved)
    )


def _admin_group(seen: Seen) -> Found | None:
    if seen.old is not None:
        return None
    group, _, member = seen.item.partition(":")
    detail = f"Members of {group} can become root."
    title = f"{member} joined the {group} group"
    return _found(seen, "detect.account.admin_group", MEDIUM, title, detail)


def _file(seen: Seen, check_id: str, severity: str, noun: str) -> Found:
    value = str(seen.new)
    first = noun[0].upper() + noun[1:]  # "PAM file" stays as it is
    if value.startswith(LINK):
        title = f"{first} linked: {seen.item}"
        detail = f"It is a link to {value.removeprefix(LINK)}."
    elif seen.old is None:
        title = f"New {noun}: {seen.item}"
        detail = "It wasn't there at the last look."
    else:
        title = f"{first} changed: {seen.item}"
        detail = "Its content differs from the last look."
    return _found(seen, check_id, severity, title, detail)


def _files(part: str) -> Callable[[Seen], Found | None]:
    check_id, severity, noun = FILES[part]
    return lambda seen: _file(seen, check_id, severity, noun)


def _systemd(seen: Seen) -> Found | None:
    if seen.item.endswith(".timer"):
        return _file(seen, "detect.systemd.timer", MEDIUM, "systemd timer")
    return _file(seen, "detect.systemd.service", MEDIUM, "systemd unit")


def _preload(seen: Seen) -> Found | None:
    if seen.old is not None:
        return None
    title = f"Library preloaded into every program: {seen.item}"
    detail = "It was added to /etc/ld.so.preload."
    return _found(seen, "detect.preload", CRITICAL, title, detail)


def _port(seen: Seen) -> Found | None:
    if seen.old is not None:
        return None
    address, _, port = seen.item.rpartition(":")
    public = seen.new == "public"
    detail = (
        "It listens on a public address or on every address."
        if public
        else "It listens on a private address, for machines on the same network."
    )
    title = f"New listening port {port} on {address}"
    return _found(seen, "detect.port", MEDIUM if public else INFO, title, detail)


RULES: dict[str, Callable[[Seen], Found | None]] = {
    "ssh_keys": _ssh_key,
    "accounts": _account,
    "admin_groups": _admin_group,
    "sudoers": _files("sudoers"),
    "pam": _files("pam"),
    "cron": _files("cron"),
    "systemd": _systemd,
    "preload": _preload,
    "ports": _port,
}


def _signal(seen: Seen, signal: Signal) -> Found | None:
    if seen.old is not None:  # still there, with another count
        return None
    title, detail, item = words(signal, seen.item, seen.new)
    return Found(signal.check_id, signal.severity, title, detail, item, seen.item, signal.watch)


def describe(seen: Seen) -> Found | None:
    """The detection for one change, or None when the change isn't one worth a row."""
    rule = RULES.get(seen.part)
    if rule:
        return rule(seen)
    signal = SIGNALS.get(seen.part)
    return _signal(seen, signal) if signal else None
