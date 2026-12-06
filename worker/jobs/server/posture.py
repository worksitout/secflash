"""Turns what Verify saw into a status per protection or harden step (core.protections).

Facts come from two places: host-audit's posture file reads (inside, the local box only) and a
look from the internet through the SSRF guard (outside: the SSH banner, the login methods SSH
offers, ssh-audit's algorithms). Each evaluator returns (status, detail, evidence). It says
"unknown" whenever it couldn't see enough, never "on" on a guess. WireGuard, Tailscale, Headscale
and Nebula are alternatives: one tunnel is enough, so the ones a box doesn't use read "not_used".
Uses: app.db (utcnow). Used by: worker.jobs.server (verify, watch, watch_rules),
tests/test_server_protections.py.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from app.db import utcnow

Verdict = tuple[str, str, dict[str, Any]]
BACKUP_FRESH = timedelta(hours=36)
PASSWORD_METHODS = {"password", "keyboard-interactive"}
INSIDE_OFF = (
    "The inside checks aren't set up, so SecFlash can't look at this box's settings. "
    "See Docs → Inside checks of this server."
)
# The alternatives to WireGuard: (name, the process that shows it's in use, host-audit's key).
MESH = {
    "ssh_tailscale": ("Tailscale", "tailscaled", "tailscale"),
    "ssh_headscale": ("Headscale", "headscale", "headscale"),
    "ssh_nebula": ("Nebula", "nebula", "nebula"),
}
SAME_CLIENT = (
    " A box that joins a Headscale elsewhere runs this same client, and which control service it "
    "uses is kept in a file with keys, which SecFlash doesn't read."
)
NOT_ON_MESH = " This box isn't on the mesh yet: the Tailscale client isn't running."


@dataclass
class Facts:
    inside: dict[str, Any] | None = None  # host-audit posture; None when not available
    inside_error: str = ""
    # {"skipped": why} or {"port", "banner", "methods", "ssh_audit", "ssh_audit_error"}
    outside: dict[str, Any] = field(default_factory=dict)
    # How old the last good backup may be: the hours set for the backup alert, when one is set.
    backup_fresh: timedelta = BACKUP_FRESH


def _part(f: Facts, name: str) -> dict[str, Any] | None:
    if f.inside is None:
        return None
    part = f.inside.get(name)
    if isinstance(part, dict) and "error" in part:
        return None
    return part if isinstance(part, dict) else None


def _no_inside(f: Facts) -> Verdict:
    return "unknown", f.inside_error or INSIDE_OFF, {}


def _procs(f: Facts) -> list[str] | None:
    if f.inside is None or not isinstance(f.inside.get("processes"), list):
        return None
    return [str(p) for p in f.inside["processes"]]


def _ago(when: datetime, now: datetime) -> str:
    hours = int((now - when).total_seconds() // 3600)
    if hours < 48:
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    return f"{hours // 24} days ago"


def backups(f: Facts) -> Verdict:
    b = _part(f, "backup")
    if b is None:
        return _no_inside(f)
    now = utcnow()
    if b.get("last_ok"):
        try:
            last = datetime.fromisoformat(str(b["last_ok"]))
        except ValueError:
            last = None
        if last is not None:
            if now - last <= f.backup_fresh:
                return "on", f"The last backup finished {_ago(last, now)}.", b
            return (
                "off",
                f"The last backup finished {_ago(last, now)}: the nightly run is failing or "
                "off. Check: journalctl -u secflash-backup",
                b,
            )
    if b.get("timer_enabled"):
        return (
            "unknown",
            "The nightly backup timer is on, but no finished backup is recorded yet. The next "
            "run of infra/backup/backup.sh records one (older copies of the script didn't).",
            b,
        )
    return "off", "No backup timer is turned on and no finished backup is recorded.", b


def crowdsec(f: Facts) -> Verdict:
    procs = _procs(f)
    if procs is None:
        return _no_inside(f)
    engine = "crowdsec" in procs
    bouncer = "crowdsec-firewall-bouncer" in procs
    ev = {"crowdsec": engine, "firewall_bouncer": bouncer}
    if engine and bouncer:
        return "on", "CrowdSec and its firewall bouncer are both running.", ev
    if engine:
        return (
            "off",
            "CrowdSec runs but no firewall bouncer does: it spots attackers and blocks nobody.",
            ev,
        )
    if bouncer:
        return "off", "The firewall bouncer runs but CrowdSec itself doesn't.", ev
    return "off", "CrowdSec isn't running on this server.", ev


def fail2ban(f: Facts) -> Verdict:
    """Installed and its service running. CrowdSec does the same job, so one is enough: a box
    that runs CrowdSec reads not_used here rather than off."""
    procs = _procs(f)
    if procs is None:
        return _no_inside(f)
    part = _part(f, "fail2ban") or {}
    running = "fail2ban" in procs
    ev = {"running": running, "installed": part.get("installed"), "enabled": part.get("enabled")}
    if running:
        boot = "" if part.get("enabled") else " It isn't set to start at boot."
        return "on", f"fail2ban is installed and its service is running.{boot}", ev
    if "crowdsec" in procs:
        return "not_used", "CrowdSec is running here, and one of the two is enough.", ev
    if part.get("installed"):
        return "off", "fail2ban is installed but its service isn't running.", ev
    return "off", "fail2ban isn't installed on this server.", ev


OLD_HOST_AUDIT = (
    "This box's host-audit is from before SecFlash read this. Update SecFlash (update.sh), "
    "then verify again."
)


def _newer_part(f: Facts, name: str) -> dict[str, Any] | Verdict:
    """A part host-audit learned to read later: an older host-audit simply doesn't send it."""
    if f.inside is None:
        return _no_inside(f)
    part = _part(f, name)
    return part if part is not None else ("unknown", OLD_HOST_AUDIT, {})


def ufw(f: Facts) -> Verdict:
    u = _newer_part(f, "ufw")
    if isinstance(u, tuple):
        return u
    if u.get("enabled"):
        return "on", "ufw is switched on and starts at boot.", u
    if u.get("installed"):
        return "off", "ufw is installed but switched off (ENABLED=no in /etc/ufw/ufw.conf).", u
    return "off", "ufw isn't set up on this server.", u


def aide(f: Facts) -> Verdict:
    a = _newer_part(f, "aide")
    if isinstance(a, tuple):
        return a
    if a.get("installed") is None:
        return "unknown", "SecFlash checks this on Debian and Ubuntu only (no dpkg here).", a
    if not a.get("installed"):
        return "off", "AIDE isn't installed on this server.", a
    if not a.get("database"):
        return "off", "AIDE is installed but has no list of files yet. Run: sudo aideinit", a
    return "on", "AIDE is installed and has its list of files to compare with.", a


def diun(f: Facts) -> Verdict:
    procs = _procs(f)
    if procs is None:
        return _no_inside(f)
    if "diun" in procs:
        return "on", "Diun is running.", {"diun": True}
    return "off", "Diun isn't running on this server.", {"diun": False}


def auto_patches(f: Facts) -> Verdict:
    u = _part(f, "unattended")
    if u is None:
        return _no_inside(f)
    if u.get("installed") is None:
        return "unknown", "SecFlash checks this on Debian and Ubuntu only (no dpkg here).", u
    if not u.get("installed"):
        return "off", "unattended-upgrades isn't installed.", u
    value = str((u.get("periodic") or {}).get("Unattended-Upgrade", ""))
    if value in ("", "0"):
        return (
            "off",
            "unattended-upgrades is installed but switched off "
            "(APT::Periodic::Unattended-Upgrade isn't set to 1).",
            u,
        )
    if not u.get("timer_enabled"):
        return "off", "apt-daily-upgrade.timer is turned off, so it never runs.", u
    return "on", "unattended-upgrades is installed, switched on and its daily timer is on.", u


def _sshd_passwords(f: Facts) -> tuple[bool | None, dict[str, Any]]:
    s = _part(f, "sshd")
    if s is None or not s.get("found"):
        return None, {}
    cfg = s.get("settings") or {}
    pw = cfg.get("passwordauthentication", "yes")
    kbd = cfg.get("kbdinteractiveauthentication") or cfg.get("challengeresponseauthentication")
    pam = cfg.get("usepam", "no")
    passwords = pw != "no" or ((kbd or "yes") != "no" and pam == "yes")
    keys = ("passwordauthentication", "kbdinteractiveauthentication", "usepam")
    return passwords, {
        "sshd_config": {k: cfg.get(k) for k in keys},
        "has_match": s.get("has_match"),
    }


def _outside_note(o: dict[str, Any]) -> str:
    return str(o.get("skipped") or "")


def ssh_keys_only(f: Facts) -> Verdict:
    o = f.outside
    methods = o.get("methods")
    inside, ev = _sshd_passwords(f)
    ev = {**ev, "methods_offered": methods}
    match_note = (
        " A Match block in sshd_config can switch passwords back on for some users; that part "
        "isn't checked."
        if ev.get("has_match")
        else ""
    )
    if methods and PASSWORD_METHODS & set(methods):
        return "off", f"SSH offers {', '.join(methods)} to anyone on the internet.", ev
    if inside:
        return (
            "off",
            "sshd_config still allows passwords (PasswordAuthentication, or keyboard-interactive "
            "with PAM).",
            ev,
        )
    if methods:
        return "on", f"From the internet SSH only offers {', '.join(methods)}.{match_note}", ev
    if inside is False:
        why = _outside_note(o) or "SSH didn't answer from outside"
        return "on", f"sshd_config turns passwords off. ({why}){match_note}", ev
    if o.get("banner") == "":
        return (
            "unknown",
            f"SSH doesn't answer from the internet on port {o.get('port')}, so there's no "
            "login to look at. Wrong port? Change it in this server's settings.",
            ev,
        )
    return "unknown", _outside_note(o) or "Couldn't see which login methods SSH offers.", ev


def ssh_crypto(f: Facts) -> Verdict:
    o = f.outside
    if o.get("skipped"):
        return "unknown", _outside_note(o), {}
    if not o.get("banner"):
        return (
            "unknown",
            f"SSH doesn't answer from the internet on port {o.get('port')}: nothing to check.",
            {},
        )
    if o.get("ssh_audit_error"):
        return "unknown", str(o["ssh_audit_error"]), {}
    weak = (o.get("ssh_audit") or {}).get("weak") or {}
    if not weak:
        return "on", "ssh-audit fails none of the algorithms SSH offers.", {"weak": {}}
    names = [n for groups in weak.values() for n in groups["broken"] + groups["weak"]]
    return "off", f"ssh-audit fails {len(names)} offered: {', '.join(names[:8])}.", {"weak": weak}


def _wireguard_up(f: Facts) -> list[str]:
    wg = _part(f, "wireguard") or {}
    return [i["name"] for i in wg.get("interfaces", []) if i.get("up")]


def _other_tunnels(f: Facts, pid: str) -> list[str]:
    """The tunnels running on this box, other than the item being judged."""
    up = _wireguard_up(f)
    names = [f"WireGuard ({', '.join(up)})"] if up and pid != "ssh_wireguard" else []
    procs = _procs(f) or []
    return names + [n for i, (n, p, _) in MESH.items() if i != pid and p in procs]


def _one_is_enough(others: list[str]) -> str:
    verb = "is" if len(others) == 1 else "are"
    return f"{' and '.join(others)} {verb} running here, and one tunnel is enough."


def ssh_wireguard(f: Facts) -> Verdict:
    o = f.outside
    wg = _part(f, "wireguard")
    up = _wireguard_up(f)
    ev: dict[str, Any] = {"ssh_answers": bool(o.get("banner")), "wireguard_up": up}
    port = o.get("port")
    others = _other_tunnels(f, "ssh_wireguard")
    if others and not up:  # if SSH is still public, that tunnel's own row says so
        return "not_used", _one_is_enough(others), {**ev, "other_tunnels": others}
    if o.get("banner"):
        return "off", f"SSH still answers from the internet on port {port}.", ev
    if not o.get("skipped"):
        how = f" and WireGuard ({', '.join(up)}) is up" if up else ""
        return "on", f"SSH doesn't answer from the internet on port {port}{how}.", ev
    if wg is None:
        return "unknown", _outside_note(o), ev
    if up:
        return (
            "unknown",
            f"WireGuard ({', '.join(up)}) is up, but whether SSH is still public couldn't be "
            f"checked from outside. {_outside_note(o)}",
            ev,
        )
    if not wg.get("tool"):
        return "off", "WireGuard isn't installed.", ev
    return "off", "WireGuard is installed but no tunnel is up.", ev


def _alternative(pid: str, f: Facts) -> Verdict:
    """One alternative to WireGuard. Running is only half of it: like WireGuard, it counts when
    SSH stopped answering from the internet. Not running is no problem while another tunnel, or
    nothing at all, is needed; only the half-done case (installed, stopped) is off."""
    name, proc, key = MESH[pid]
    procs = _procs(f)
    if procs is None:
        return _no_inside(f)
    o = f.outside
    port = o.get("port")
    part = (_part(f, "mesh") or {}).get(key) or {}
    running, installed = proc in procs, bool(part.get("tool") or part.get("config"))
    others = _other_tunnels(f, pid)
    closed = "banner" in o and not o["banner"]
    ev: dict[str, Any] = {
        "ssh_answers": bool(o.get("banner")),
        "running": running,
        "installed": installed,
        "other_tunnels": others,
    }
    client = "tailscaled" in procs
    if running:
        hint = NOT_ON_MESH if pid == "ssh_headscale" and not client else ""
        if o.get("banner"):
            why = f"{name} is running, but SSH still answers from the internet on port {port}."
            return "off", why + hint, ev
        if closed:
            why = f"SSH doesn't answer from the internet on port {port} and {name} is running."
            return "on", why, ev
        why = f"{name} is running, but whether SSH is still public couldn't be checked from "
        return "unknown", f"{why}outside. {_outside_note(o)}{hint}", ev
    if others:
        note = SAME_CLIENT if pid == "ssh_headscale" and client else ""
        return "not_used", _one_is_enough(others) + note, ev
    if closed:
        return "not_used", f"SSH already doesn't answer from the internet on port {port}.", ev
    if installed:
        return "off", f"{name} is installed but isn't running.", ev
    return "not_used", "Not set up here, and one tunnel is enough.", ev


def _alternative_check(pid: str) -> Callable[[Facts], Verdict]:
    return lambda f: _alternative(pid, f)


EVALUATORS: dict[str, Callable[[Facts], Verdict]] = {
    "backups": backups,
    "crowdsec": crowdsec,
    "fail2ban": fail2ban,
    "diun": diun,
    "auto_patches": auto_patches,
    "ufw": ufw,
    "aide": aide,
    "ssh_keys_only": ssh_keys_only,
    "ssh_crypto": ssh_crypto,
    "ssh_wireguard": ssh_wireguard,
    **{pid: _alternative_check(pid) for pid in MESH},
}
