"""host-audit's posture facts: a fixed set of read-only file reads on the host (mounted read-only
at /host) that answer the Server page's Verify buttons. No commands run, nothing is written, and
only what each check needs is returned (never file contents that can hold secrets: WireGuard
configs are listed by name only, processes only when their name is on a fixed list).

- unattended-upgrades: installed (dpkg status), APT::Periodic settings, the apt timer enabled;
- sshd: the effective PasswordAuthentication and friends from sshd_config and its Includes;
- WireGuard: the wg tool, config names in /etc/wireguard, WireGuard interfaces and whether up;
- Tailscale, Headscale, Nebula: whether their program and usual config or state path exist (their
  files hold keys, so they're never opened);
- fail2ban: installed (dpkg status) and its service enabled at boot;
- ufw: its config file is there and says ENABLED=yes (ufw.conf holds no rules and no secrets);
- AIDE: installed (dpkg status) and its database file exists (never opened);
- processes: CrowdSec, its firewall bouncer, fail2ban, Diun, tailscaled, headscale and nebula
  running (host-wide, containers included);
- backups: the time infra/backup/backup.sh last finished, and whether its timer is enabled.
Uses: pathlib, re. Used by: infra/host-audit/control.py, tests/test_server_protections.py.
"""

import glob
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_FILE = 200_000
SSH_KEYS = (
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "challengeresponseauthentication",
    "usepam",
    "permitrootlogin",
)
SSH_MULTI = ("listenaddress", "port")
# /proc/<pid>/comm is cut at 15 characters.
WATCHED = {
    "crowdsec": "crowdsec",
    "crowdsec-firewa": "crowdsec-firewall-bouncer",
    "cs-firewall-bou": "crowdsec-firewall-bouncer",
    "fail2ban-server": "fail2ban",
    "diun": "diun",
    "tailscaled": "tailscaled",
    "headscale": "headscale",
    "nebula": "nebula",
}
# Alternatives to WireGuard: (where the program lives, the usual config or state path). Nebula's
# quick start writes config.yaml and its own unit file reads config.yml.
MESH = {
    "tailscale": (
        ("usr/sbin/tailscaled", "usr/bin/tailscaled", "usr/local/bin/tailscaled"),
        ("var/lib/tailscale/tailscaled.state",),
    ),
    "headscale": (
        ("usr/bin/headscale", "usr/local/bin/headscale"),
        ("etc/headscale/config.yaml",),
    ),
    "nebula": (
        ("usr/local/bin/nebula", "usr/bin/nebula"),
        ("etc/nebula/config.yml", "etc/nebula/config.yaml"),
    ),
}
BACKUP_STAMP = "var/lib/secflash/backup-last-ok"
WANTS = "etc/systemd/system/timers.target.wants"
PERIODIC = re.compile(r'APT::Periodic::(Unattended-Upgrade|Update-Package-Lists)\s+"([^"]*)"')


def _read(path: Path) -> str:
    try:
        with path.open(errors="replace") as fh:
            return fh.read(MAX_FILE)
    except OSError:
        return ""


def _exists(path: Path) -> bool:
    try:
        return path.exists() or path.is_symlink()
    except OSError:
        return False


def _masked(host: Path, unit: str) -> bool:
    link = host / "etc/systemd/system" / unit
    try:
        return link.is_symlink() and str(link.readlink()) == "/dev/null"
    except OSError:
        return False


def os_release(host: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in _read(host / "etc/os-release").splitlines():
        key, sep, value = line.partition("=")
        if sep and key in ("ID", "VERSION_ID", "PRETTY_NAME"):
            out[key.lower()] = value.strip().strip('"')[:80]
    return out


def dpkg_installed(host: Path, package: str) -> bool | None:
    """True/False from dpkg's status file; None when the box has no dpkg (not Debian/Ubuntu)."""
    status = host / "var/lib/dpkg/status"
    if not status.exists():
        return None
    try:
        text = status.read_text(errors="replace")
    except OSError:
        return None
    for stanza in text.split("\n\n"):
        if re.search(rf"^Package: {re.escape(package)}$", stanza, re.M):
            return bool(re.search(r"^Status: .*\binstalled$", stanza, re.M))
    return False


def unattended(host: Path) -> dict[str, Any]:
    periodic: dict[str, str] = {}
    files = [host / "etc/apt/apt.conf"]
    files += sorted((host / "etc/apt/apt.conf.d").glob("*"))
    for f in files:  # apt reads them in this order; a later value wins
        if f.is_file():
            for key, value in PERIODIC.findall(_read(f)):
                periodic[key] = value
    unit = "apt-daily-upgrade.timer"
    return {
        "installed": dpkg_installed(host, "unattended-upgrades"),
        "periodic": periodic,
        "timer_enabled": _exists(host / WANTS / unit) and not _masked(host, unit),
    }


def fail2ban(host: Path) -> dict[str, Any]:
    """Installed (dpkg's status file) and whether systemd starts its service at boot. Whether it
    is running now is the process list's answer."""
    unit = "fail2ban.service"
    wanted = host / "etc/systemd/system/multi-user.target.wants" / unit
    return {
        "installed": dpkg_installed(host, "fail2ban"),
        "enabled": _exists(wanted) and not _masked(host, unit),
    }


def ufw(host: Path) -> dict[str, Any]:
    """Whether ufw is set up and switched on: "ufw enable" writes ENABLED=yes to its config."""
    conf = host / "etc/ufw/ufw.conf"
    if not conf.is_file():
        return {"installed": False, "enabled": False}
    enabled = False
    for line in _read(conf).splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key.strip() == "ENABLED":
            enabled = value.strip().strip("\"'").lower() == "yes"
    return {"installed": True, "enabled": enabled}


def aide(host: Path) -> dict[str, Any]:
    """Installed, and whether the list of files it compares with was made (aideinit)."""
    return {
        "installed": dpkg_installed(host, "aide"),
        "database": _exists(host / "var/lib/aide/aide.db"),
    }


def _sshd_lines(host: Path, path: str, depth: int = 0) -> list[tuple[str, str]]:
    """(keyword, value) pairs in the order sshd reads them, Includes expanded in place, up to the
    first Match block (what follows only applies to some connections)."""
    if depth > 5:
        return []
    out: list[tuple[str, str]] = []
    for raw in _read(host / path.lstrip("/")).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"[\s=]+", line, maxsplit=1)
        key = parts[0].lower()
        value = parts[1].strip().strip('"') if len(parts) > 1 else ""
        if key == "match":
            out.append(("match", ""))
            break
        if key == "include":
            for pattern in value.split():
                full = pattern if pattern.startswith("/") else f"/etc/ssh/{pattern}"
                matches = sorted(glob.glob(str(host / full.lstrip("/"))))
                for m in matches:
                    if not Path(m).is_relative_to(host) or ".." in Path(m).parts:
                        continue
                    rel = "/" + str(Path(m).relative_to(host))
                    sub = _sshd_lines(host, rel, depth + 1)
                    out += sub
                    if sub and sub[-1][0] == "match":
                        return out
            continue
        out.append((key, value))
    return out


def sshd(host: Path) -> dict[str, Any]:
    main = "/etc/ssh/sshd_config"
    if not (host / main.lstrip("/")).is_file():
        return {"found": False, "settings": {}}
    settings: dict[str, Any] = {k: [] for k in SSH_MULTI}
    has_match = False
    for key, value in _sshd_lines(host, main):
        if key == "match":
            has_match = True
        elif key in SSH_MULTI:
            settings[key].append(value[:80])
        elif key in SSH_KEYS and key not in settings:  # sshd keeps the first value it reads
            settings[key] = value.lower()[:40]
    return {"found": True, "settings": settings, "has_match": has_match}


def wireguard(host: Path) -> dict[str, Any]:
    tool = any(_exists(host / p) for p in ("usr/bin/wg", "usr/sbin/wg", "bin/wg"))
    try:
        confs = sorted(p.stem for p in (host / "etc/wireguard").glob("*.conf"))[:20]
    except OSError:
        confs = []
    interfaces: list[dict[str, Any]] = []
    try:
        nets = sorted((host / "sys/class/net").iterdir())
    except OSError:
        nets = []
    for dev in nets:
        if "DEVTYPE=wireguard" not in _read(dev / "uevent"):
            continue
        try:
            flags = int(_read(dev / "flags").strip() or "0", 16)
        except ValueError:
            flags = 0
        interfaces.append({"name": dev.name[:20], "up": bool(flags & 0x1)})
    return {"tool": tool, "configs": confs, "interfaces": interfaces}


def mesh(host: Path) -> dict[str, dict[str, bool]]:
    """Only whether the paths exist: Tailscale's state and Nebula's and Headscale's configs hold
    or point at keys, so none of them is read."""
    return {
        name: {
            "tool": any(_exists(host / p) for p in tools),
            "config": any(_exists(host / p) for p in configs),
        }
        for name, (tools, configs) in MESH.items()
    }


def processes(proc: Path) -> list[str]:
    seen: set[str] = set()
    try:
        pids = [p for p in proc.iterdir() if p.name.isdigit()]
    except OSError:
        return []
    for pid in pids:
        name = _read(pid / "comm").strip()
        if name in WATCHED:
            seen.add(WATCHED[name])
    return sorted(seen)


def backup(host: Path) -> dict[str, Any]:
    stamp = _read(host / BACKUP_STAMP).strip()[:40]
    last_ok: str | None = None
    try:
        last_ok = datetime.fromisoformat(stamp.replace("Z", "+00:00")).isoformat()
    except ValueError:
        last_ok = None
    timer_stamp = host / "var/lib/systemd/timers/stamp-secflash-backup.timer"
    try:
        ran = datetime.fromtimestamp(timer_stamp.stat().st_mtime, UTC).isoformat()
    except OSError:
        ran = None
    return {
        "last_ok": last_ok,
        "timer_enabled": _exists(host / WANTS / "secflash-backup.timer"),
        "timer_last_run": ran,
    }


def collect(host: Path, proc: Path) -> dict[str, Any]:
    """All posture facts. One part failing leaves an "error" in its place, never the rest."""
    parts = {
        "os": lambda: os_release(host),
        "unattended": lambda: unattended(host),
        "fail2ban": lambda: fail2ban(host),
        "ufw": lambda: ufw(host),
        "aide": lambda: aide(host),
        "sshd": lambda: sshd(host),
        "wireguard": lambda: wireguard(host),
        "mesh": lambda: mesh(host),
        "processes": lambda: processes(proc),
        "backup": lambda: backup(host),
    }
    out: dict[str, Any] = {}
    for name, fn in parts.items():
        try:
            out[name] = fn()
        except Exception as exc:  # noqa: BLE001 (one part failing must not hide the others)
            out[name] = {"error": f"{type(exc).__name__}"}
    return out
