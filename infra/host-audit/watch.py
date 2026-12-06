"""host-audit's host watch: what the things an intruder uses to stay on a box look like right now,
from read-only file reads under /host and /proc. No command runs and nothing is written. Each part
is a flat map of item to value that the worker compares with the last look. A part that can't be
read says so (ok: false) instead of looking empty, so a failed read is never taken for a change.
Nothing that can hold a secret leaves: files go out as a short hash, SSH keys as their type and
fingerprint, and from /etc/shadow only whether a password is empty, locked or set.

Uses: accounts, inventory (listeners), hashlib, os.
Used by: control.py, events.py and its readers (Unreadable, Items), tests/test_host_watch.py.
"""

import hashlib
import os
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

import accounts
import inventory

VERSION = 1  # raise when a part's items change shape: the worker then starts a new baseline
MAX_FILE = 2_000_000
MAX_ITEMS = 3000
MAX_ACCOUNTS = 500
MAX_PRELOAD = 50
HASH_LENGTH = 16

SUDOERS = (("etc/sudoers", 0), ("etc/sudoers.d", 0))
PAM = (("etc/pam.d", 0),)
CRON = (
    ("etc/crontab", 0),
    ("etc/anacrontab", 0),
    ("etc/cron.d", 0),
    ("etc/cron.hourly", 0),
    ("etc/cron.daily", 0),
    ("etc/cron.weekly", 0),
    ("etc/cron.monthly", 0),
    ("var/spool/cron", 1),  # crontabs/<user> on Debian, <user> on Red Hat
)
# Where an admin, or an intruder, puts units: every file, by content, with the folders that
# switch a unit on (*.wants) and change one (*.d).
UNITS = (
    ("etc/systemd/system", 1),
    ("etc/systemd/user", 1),
    ("usr/local/lib/systemd/system", 1),
)
# Where packages put units: names only, because every package update rewrites their content
# (the audit's AIDE check covers that).
PACKAGE_UNITS = ("usr/lib/systemd/system", "lib/systemd/system")
UNIT_KINDS = (".service", ".timer")
PRELOAD = "etc/ld.so.preload"

Items = dict[str, Any]


class Unreadable(Exception):
    """A file or folder that is there but couldn't be read."""


def _bytes(path: Path) -> bytes | None:
    """The file's first bytes, or None when it isn't there."""
    try:
        with path.open("rb") as fh:
            return fh.read(MAX_FILE)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise Unreadable(f"{path.name}: {type(exc).__name__}") from exc


def _text(path: Path) -> str | None:
    raw = _bytes(path)
    return None if raw is None else raw.decode("utf-8", errors="replace")


def _needed(path: Path) -> str:
    """A file every Linux box has: missing counts as unreadable."""
    text = _text(path)
    if not text:
        raise Unreadable(f"{path.name}: missing or empty")
    return text


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:HASH_LENGTH]


def _entries(folder: Path) -> list[os.DirEntry[str]]:
    try:
        with os.scandir(folder) as found:
            return sorted(found, key=lambda e: e.name)
    except (FileNotFoundError, NotADirectoryError):
        return []
    except OSError as exc:
        raise Unreadable(f"{folder.name}: {type(exc).__name__}") from exc


def _link(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError as exc:
        raise Unreadable(f"{path.name}: {type(exc).__name__}") from exc


def _walk(host: Path, rel: str, depth: int, out: Items) -> None:
    """Add the file at rel, or every file under the folder rel, as "/path": value. A link is kept
    as where it points, never followed."""
    path = host / rel
    if path.is_symlink():
        out["/" + rel] = f"-> {_link(path)}"
        return
    if not path.is_dir():
        raw = _bytes(path)
        if raw is not None:
            out["/" + rel] = _digest(raw)
        return
    for entry in _entries(path):
        child = f"{rel}/{entry.name}"
        if entry.is_dir(follow_symlinks=False):
            if depth > 0:
                _walk(host, child, depth - 1, out)
        else:
            _walk(host, child, 0, out)


def _files(host: Path, places: tuple[tuple[str, int], ...]) -> Items:
    out: Items = {}
    for rel, depth in places:
        _walk(host, rel, depth, out)
    return out


def _passwd(host: Path) -> list[list[str]]:
    rows = [r.split(":") for r in _needed(host / "etc/passwd").splitlines()]
    rows = [r for r in rows if len(r) >= 7 and not r[0].startswith("#")]
    if len(rows) > MAX_ACCOUNTS:
        raise Unreadable("passwd: too many accounts")
    return rows


def _password_state(field: str | None) -> str:
    if field is None:
        return "none"
    if field == "":
        return "empty"
    return "locked" if field.startswith(("!", "*")) else "set"


def account_items(host: Path) -> Items:
    shadow = {
        r[0]: r[1]
        for line in _needed(host / "etc/shadow").splitlines()
        if len(r := line.split(":")) >= 2
    }
    return {
        r[0]: {"uid": r[2], "shell": r[6], "password": _password_state(shadow.get(r[0]))}
        for r in _passwd(host)
    }


def admin_group_items(host: Path) -> Items:
    out: Items = {}
    for line in _needed(host / "etc/group").splitlines():
        row = line.split(":")
        if len(row) >= 4 and row[0] in accounts.ADMIN_GROUPS:
            out.update({f"{row[0]}:{member}": "" for member in row[3].split(",") if member})
    return out


def _home(host: Path, field: str) -> Path | None:
    home = PurePosixPath(field)
    if not home.is_absolute() or ".." in home.parts:
        return None
    return host.joinpath(*home.parts[1:])


def ssh_key_items(host: Path) -> Items:
    out: Items = {}
    for row in _passwd(host):
        home = _home(host, row[5])
        if home is None:
            continue
        for name in ("authorized_keys", "authorized_keys2"):
            text = _text(home / ".ssh" / name) or ""
            for key in accounts.keys_in(text, row[0]):
                out[f"{row[0]} {key['fingerprint']}"] = key["type"]
    return out


def unit_items(host: Path) -> Items:
    out = _files(host, UNITS)
    for rel in PACKAGE_UNITS:
        folder = host / rel
        if folder.parent.is_symlink():  # /lib is /usr/lib on a merged system: once is enough
            continue
        for entry in _entries(folder):
            if entry.name.endswith(UNIT_KINDS):
                out[f"/{rel}/{entry.name}"] = ""
    return out


def preload_items(host: Path) -> Items:
    text = _text(host / PRELOAD) or ""
    lines = [line.split("#", 1)[0] for line in text.splitlines()]
    names = [name for line in lines for name in line.replace(":", " ").split()]
    if len(names) > MAX_PRELOAD:
        raise Unreadable("ld.so.preload: too many entries")
    return dict.fromkeys(names, "")


def port_items(proc: Path) -> Items:
    """Listening ports other machines could reach. Loopback ones come and go with every tool."""
    _needed(proc / "1/net/tcp")
    rows = inventory.listeners(proc)
    return {f"{r['address']}:{r['port']}": r["scope"] for r in rows if r["scope"] != "local"}


def _part(read: Callable[[], Items]) -> dict[str, Any]:
    try:
        items = read()
    except Unreadable as exc:
        return {"ok": False, "why": str(exc)}
    except Exception as exc:  # noqa: BLE001 (one part failing must not hide the others)
        return {"ok": False, "why": type(exc).__name__}
    if len(items) > MAX_ITEMS:
        return {"ok": False, "why": "too many items"}
    return {"ok": True, "items": items}


def collect(host: Path, proc: Path) -> dict[str, Any]:
    parts: dict[str, Callable[[], Items]] = {
        "accounts": lambda: account_items(host),
        "admin_groups": lambda: admin_group_items(host),
        "ssh_keys": lambda: ssh_key_items(host),
        "sudoers": lambda: _files(host, SUDOERS),
        "pam": lambda: _files(host, PAM),
        "cron": lambda: _files(host, CRON),
        "systemd": lambda: unit_items(host),
        "preload": lambda: preload_items(host),
        "ports": lambda: port_items(proc),
    }
    return {"version": VERSION, "parts": {name: _part(read) for name, read in parts.items()}}
