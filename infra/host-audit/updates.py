"""host-audit's updates facts: what the updates and backup watch needs, from a fixed set of
read-only file reads on the host (mounted at /host). No command runs and nothing is written.

- unattended and backup: the same reads Verify uses (posture.py);
- pending: packages whose installed version (dpkg's status file) is older than the one in apt's
  security lists (/var/lib/apt/lists/*security*_Packages), as names and versions. Lists apt keeps
  as .lz4 can't be read here; then the count in /var/lib/update-notifier/updates-available is
  given, when that file exists. Held packages are counted apart, never as waiting;
- last_run: when apt's daily job last finished an unattended-upgrade without an error
  (/var/lib/apt/periodic/upgrade-stamp) and last refreshed the lists (update-stamp,
  update-success-stamp), and whether the last run in unattended-upgrades.log ended with errors
  (counted, no line leaves the box);
- reboot: the running kernel against the newest in /boot, and since when that newest one has been
  there (its initrd, written when it was installed). /run/reboot-required can't be read: /host/run
  is hidden on purpose.
A box without dpkg (dnf, yum, zypper...) answers readable: False for pending.
Uses: posture, inventory (kernel). Used by: infra/host-audit/control.py, tests/test_updates_read.py.
"""

import bz2
import gzip
import lzma
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

import inventory
import posture

DPKG_STATUS = "var/lib/dpkg/status"
LISTS = "var/lib/apt/lists"
PERIODIC = "var/lib/apt/periodic"
UU_LOG = "var/log/unattended-upgrades/unattended-upgrades.log"
NOTIFIER = "var/lib/update-notifier/updates-available"
LOG_TAIL = 100_000
MAX_NAMED = 200
# A list from a security pocket: security.debian.org_..., ..._noble-security_..., debian-security.
SECURITY_LIST = re.compile(r"^security\.|-security_|debian-security")
# How apt may keep a list, by what follows "_Packages" in its name. lz4 has no reader here.
OPENERS: dict[str, Callable[..., IO[Any]]] = {
    "": open,
    ".gz": gzip.open,
    ".xz": lzma.open,
    ".bz2": bz2.open,
}
NOTIFIER_SECURITY = re.compile(
    r"(\d+) (?:of these updates (?:is a|are) (?:standard )?security updates?"
    r"|updates? (?:is a|are) security updates?)"
)
RUN_START = "Starting unattended upgrades script"
RUN_OK = ("All upgrades installed", "No packages found that can be upgraded unattended")
RPM_PATHS = ("var/lib/rpm", "var/lib/dnf", "usr/lib/sysimage/rpm")


def _mtime(path: Path) -> str | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, UTC).isoformat()
    except OSError:
        return None


def _stanzas(lines: Iterator[str]) -> Iterator[dict[str, str]]:
    """The Package, Status, Architecture and Version of each stanza of a dpkg or apt file."""
    keep = ("Package", "Status", "Architecture", "Version")
    row: dict[str, str] = {}
    for line in lines:
        if not line.strip():
            if row:
                yield row
            row = {}
            continue
        key, sep, value = line.partition(":")
        if sep and key in keep:
            row[key] = value.strip()
    if row:
        yield row


def _order(char: str) -> int:
    if char == "~":
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _compare_part(a: str, b: str) -> int:
    """dpkg's order for one part of a version: text and numbers in turn, "~" before anything."""
    while a or b:
        ta, tb = re.match(r"\D*", a), re.match(r"\D*", b)
        sa, sb = (ta.group() if ta else ""), (tb.group() if tb else "")
        for i in range(max(len(sa), len(sb))):
            x = _order(sa[i]) if i < len(sa) else 0
            y = _order(sb[i]) if i < len(sb) else 0
            if x != y:
                return x - y
        a, b = a[len(sa) :], b[len(sb) :]
        da, db = re.match(r"\d*", a), re.match(r"\d*", b)
        na, nb = (da.group() if da else ""), (db.group() if db else "")
        if int(na or 0) != int(nb or 0):
            return int(na or 0) - int(nb or 0)
        a, b = a[len(na) :], b[len(nb) :]
    return 0


def _split(version: str) -> tuple[int, str, str]:
    epoch, sep, rest = version.partition(":")
    if not sep or not epoch.isdigit():
        epoch, rest = "0", version
    upstream, dash, revision = rest.rpartition("-")
    if not dash:
        upstream, revision = rest, ""
    return int(epoch), upstream, revision


def version_newer(candidate: str, installed: str) -> bool:
    """Whether candidate is a newer Debian version than installed (dpkg --compare-versions gt)."""
    ea, ua, ra = _split(candidate)
    eb, ub, rb = _split(installed)
    if ea != eb:
        return ea > eb
    upstream = _compare_part(ua, ub)
    return upstream > 0 if upstream else _compare_part(ra, rb) > 0


def _installed(host: Path) -> tuple[dict[tuple[str, str], str], int] | None:
    """Installed packages as (name, architecture) -> version, and how many are held. None when the
    box has no dpkg."""
    status = host / DPKG_STATUS
    if not status.is_file():
        return None
    found: dict[tuple[str, str], str] = {}
    held = 0
    with status.open(errors="replace") as fh:
        for row in _stanzas(fh):
            state = row.get("Status", "")
            if not state.endswith(" installed") or "Package" not in row or "Version" not in row:
                continue
            if state.startswith("hold"):
                held += 1
                continue
            found[(row["Package"], row.get("Architecture", ""))] = row["Version"]
    return found, held


def _security_lists(host: Path) -> tuple[list[Path], int]:
    """The security lists that can be read, and how many can't (kept in a format without a
    reader here, lz4 mostly)."""
    try:
        files = sorted((host / LISTS).glob("*_Packages*"))
    except OSError:
        return [], 0
    readable, skipped = [], 0
    for f in files:
        if not SECURITY_LIST.search(f.name):
            continue
        suffix = f.name.partition("_Packages")[2]
        if suffix in OPENERS:
            readable.append(f)
        else:
            skipped += 1
    return readable, skipped


def _notifier(host: Path) -> dict[str, Any] | None:
    """Ubuntu's own count of waiting security updates, written by update-notifier."""
    path = host / NOTIFIER
    try:
        text = path.read_text(errors="replace")[:4000]
    except OSError:
        return None
    hit = NOTIFIER_SECURITY.search(text)
    if hit is None:
        # The file is there and names no security updates: none are waiting.
        return {"count": 0, "at": _mtime(path)} if "can be" in text else None
    return {"count": int(hit.group(1)), "at": _mtime(path)}


def _lists_at(host: Path) -> str | None:
    stamps = [_mtime(host / PERIODIC / n) for n in ("update-stamp", "update-success-stamp")]
    return max((s for s in stamps if s), default=None)


def pending(host: Path) -> dict[str, Any]:
    installed = _installed(host)
    if installed is None:
        rpm = any((host / p).exists() for p in RPM_PATHS)
        return {"readable": False, "why": "rpm" if rpm else "no_dpkg"}
    have, held = installed
    files, skipped = _security_lists(host)
    base = {"held": held, "lists_at": _lists_at(host)}
    if not files:
        note = _notifier(host)
        if note is not None:
            return {**base, "readable": True, "source": "notifier", "count": note["count"]}
        return {**base, "readable": False, "why": "compressed" if skipped else "no_lists"}
    waiting: dict[str, dict[str, str]] = {}
    for f in files:
        opener = OPENERS[f.name.partition("_Packages")[2]]
        with opener(f, "rt", errors="replace") as fh:
            for row in _stanzas(fh):
                name, version = row.get("Package"), row.get("Version")
                if not name or not version:
                    continue
                mine = have.get((name, row.get("Architecture", "")))
                if mine is None or not version_newer(version, mine):
                    continue
                seen = waiting.get(name)
                if seen is None or version_newer(version, seen["candidate"]):
                    waiting[name] = {
                        "name": name[:80],
                        "installed": mine[:60],
                        "candidate": version[:60],
                    }
    rows = sorted(waiting.values(), key=lambda r: r["name"])
    return {
        **base,
        "readable": True,
        "source": "lists",
        "count": len(rows),
        "packages": rows[:MAX_NAMED],
        "partial": skipped > 0,
    }


def _log(host: Path) -> dict[str, Any]:
    """Whether the last run in unattended-upgrades' log ended well. Only that and a count."""
    path = host / UU_LOG
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            fh.seek(max(0, fh.tell() - LOG_TAIL))
            text = fh.read().decode(errors="replace")
    except OSError:
        return {"found": False}
    start = text.rfind(RUN_START)
    if start < 0:
        return {"found": True, "at": _mtime(path), "last_run_ok": None, "errors": 0}
    last = text[start:].splitlines()
    errors = sum(1 for line in last if " ERROR " in line)
    ended = any(mark in line for line in last for mark in RUN_OK)
    return {
        "found": True,
        "at": _mtime(path),
        "last_run_ok": ended and not errors,
        "errors": errors,
    }


def last_run(host: Path) -> dict[str, Any]:
    return {
        "upgrade_ok_at": _mtime(host / PERIODIC / "upgrade-stamp"),
        "lists_ok_at": _lists_at(host),
        "log": _log(host),
    }


def reboot(host: Path, proc: Path) -> dict[str, Any]:
    kernel = inventory.kernel(host, proc)
    since = None
    if kernel.get("reboot_needed") and kernel.get("newest"):
        since = _mtime(host / "boot" / f"initrd.img-{kernel['newest']}")
    return {**kernel, "newest_since": since}


def collect(host: Path, proc: Path) -> dict[str, Any]:
    """All updates facts. One part failing leaves an "error" in its place, never the rest."""
    parts: dict[str, Callable[[], Any]] = {
        "unattended": lambda: posture.unattended(host),
        "backup": lambda: posture.backup(host),
        "pending": lambda: pending(host),
        "last_run": lambda: last_run(host),
        "reboot": lambda: reboot(host, proc),
    }
    out: dict[str, Any] = {}
    for name, fn in parts.items():
        try:
            out[name] = fn()
        except Exception as exc:  # noqa: BLE001 (one part failing must not hide the others)
            out[name] = {"error": f"{type(exc).__name__}"}
    return out
