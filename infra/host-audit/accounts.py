"""Who can log in to the host and become admin, from its account files. From /etc/shadow only
whether a password is empty is read; a hash never leaves this module. SSH keys are returned as
their type and SHA256 fingerprint, never the key's comment (often a person's email address).

Uses: hostfiles, base64, hashlib, re. Used by: inventory.py, watch.py, tests/test_host_inventory.py.
"""

import base64
import binascii
import contextlib
import hashlib
import re
from pathlib import Path
from typing import Any

from hostfiles import read

ADMIN_GROUPS = {"sudo", "wheel", "admin", "docker"}
NO_LOGIN = ("nologin", "false", "sync")
KEY = re.compile(r"(?:^|\s)((?:sk-)?(?:ssh|ecdsa)-[a-z0-9@.-]+)\s+([A-Za-z0-9+/]+={0,2})(?:\s|$)")
MAX_KEYS = 200
MAX_HOMES = 100


def _rows(text: str, fields: int) -> list[list[str]]:
    rows = [line.split(":") for line in text.splitlines() if line and not line.startswith("#")]
    return [r for r in rows if len(r) >= fields]


def _fingerprint(b64: str) -> str | None:
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    digest = base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    return f"SHA256:{digest}"


def keys_in(text: str, user: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = KEY.search(line)
        fingerprint = _fingerprint(m.group(2)) if m else None
        if m and fingerprint:
            out.append({"user": user, "type": m.group(1), "fingerprint": fingerprint})
    return out


def ssh_keys(host: Path) -> list[dict[str, str]]:
    homes: list[tuple[str, Path]] = [("root", host / "root")]
    with contextlib.suppress(OSError):
        homes += [(p.name, p) for p in sorted((host / "home").iterdir())[:MAX_HOMES]]
    keys: list[dict[str, str]] = []
    for user, home in homes:
        for name in ("authorized_keys", "authorized_keys2"):
            keys += keys_in(read(home / ".ssh" / name), user)
    return sorted(keys, key=lambda k: (k["user"], k["fingerprint"]))[:MAX_KEYS]


def nopasswd(host: Path) -> list[str]:
    """Who sudo lets in without a password, from /etc/sudoers and /etc/sudoers.d."""
    texts = [read(host / "etc/sudoers")]
    try:
        files = sorted((host / "etc/sudoers.d").iterdir())
    except OSError:
        files = []
    # sudo itself ignores files with a dot or ending in ~.
    texts += [read(p) for p in files if "." not in p.name and not p.name.endswith("~")]
    who: set[str] = set()
    for text in texts:
        for raw in text.splitlines():
            line = raw.strip()
            if line and not line.startswith(("#", "Defaults")) and "NOPASSWD" in line:
                who.add(line.split()[0])
    return sorted(who)


def collect(host: Path) -> dict[str, Any]:
    passwd = _rows(read(host / "etc/passwd"), 7)
    shadow = _rows(read(host / "etc/shadow"), 2)
    groups = _rows(read(host / "etc/group"), 4)
    admin = {
        r[0]: [m for m in r[3].split(",") if m]
        for r in groups
        if r[0] in ADMIN_GROUPS and r[3].strip()
    }
    login = [
        r[0]
        for r in passwd
        if (r[2] == "0" or (r[2].isdigit() and int(r[2]) >= 1000))
        and not r[6].rsplit("/", 1)[-1].startswith(NO_LOGIN)
    ]
    return {
        "readable": bool(passwd),
        "uid0_extra": [r[0] for r in passwd if r[2] == "0" and r[0] != "root"],
        "empty_password": [r[0] for r in shadow if r[1] == ""],
        "login_users": login,
        "admin_groups": admin,
        "nopasswd": nopasswd(host),
        "ssh_keys": ssh_keys(host),
    }
