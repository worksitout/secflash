"""Tests for server protections and harden steps: host-audit's posture reads against a fake host
root, each Verify evaluator (on, off, unknown), ssh-audit against a fake SSH server and against
real ssh-audit output, and the API → queue → worker → status loop, MCP included.

Uses: tests.fake_ssh, tests.helpers, infra/host-audit (posture.py, control.py),
worker.jobs.server (posture, sshaudit, verify, outside, hostaudit), app.mcptools.servers.
Used by: pytest.
"""

import importlib.util
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.db import utcnow
from app.mcptools.servers import _posture
from app.models import Server, ServerProtection
from core.protections import BY_ID, REGISTRY, STATUSES, verifiable_ids
from tests.fake_ssh import fake_ssh
from tests.helpers import client, invite_user, setup_admin
from worker.jobs.server import hostaudit, outside, sshaudit
from worker.jobs.server import verify as verify_job
from worker.jobs.server.posture import EVALUATORS, Facts
from worker.main import run_one

ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures" / "ssh_audit"


def _load(name: str, file: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, ROOT / "infra" / "host-audit" / file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _fake_host(root: Path) -> tuple[Path, Path]:
    host, proc = root / "host", root / "proc"
    _write(host, "etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\n')
    _write(
        host,
        "var/lib/dpkg/status",
        "Package: openssh-server\nStatus: install ok installed\n\n"
        "Package: unattended-upgrades\nStatus: install ok installed\nVersion: 2.9\n\n"
        "Package: fail2ban\nStatus: install ok installed\nVersion: 1.0.2\n",
    )
    _write(
        host,
        "etc/apt/apt.conf.d/20auto-upgrades",
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
    )
    (host / "etc/systemd/system/timers.target.wants").mkdir(parents=True)
    (host / "etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer").symlink_to(
        "/lib/systemd/system/apt-daily-upgrade.timer"
    )
    _write(
        host,
        "etc/ssh/sshd_config",
        "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nUsePAM yes\n"
        "Port 22\nMatch User deploy\n  PasswordAuthentication yes\n",
    )
    _write(
        host,
        "etc/ssh/sshd_config.d/10-keys.conf",
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
    )
    _write(host, "etc/wireguard/wg0.conf", "[Interface]\nPrivateKey = c2VjcmV0\n")
    _write(host, "sys/class/net/wg0/uevent", "DEVTYPE=wireguard\nINTERFACE=wg0\n")
    _write(host, "sys/class/net/wg0/flags", "0x91\n")
    _write(host, "sys/class/net/eth0/uevent", "INTERFACE=eth0\n")
    (host / "usr/bin").mkdir(parents=True)
    (host / "usr/bin/wg").touch()
    _write(host, "var/lib/secflash/backup-last-ok", "2026-10-30T03:31:00Z\n")
    _write(proc, "1/comm", "systemd\n")
    _write(proc, "40/comm", "crowdsec\n")
    _write(proc, "41/comm", "crowdsec-firewa\n")
    _write(proc, "42/comm", "sshd\n")
    _write(proc, "43/comm", "fail2ban-server\n")
    (host / "etc/systemd/system/multi-user.target.wants").mkdir(parents=True)
    (host / "etc/systemd/system/multi-user.target.wants/fail2ban.service").symlink_to(
        "/lib/systemd/system/fail2ban.service"
    )
    _write(proc, "self/comm", "python3\n")
    return host, proc


def test_posture_reads_the_fake_host(tmp_path: Path) -> None:
    posture = _load("host_audit_posture", "posture.py")
    host, proc = _fake_host(tmp_path)
    facts = posture.collect(host, proc)
    assert facts["os"]["id"] == "ubuntu"
    assert facts["unattended"] == {
        "installed": True,
        "periodic": {"Update-Package-Lists": "1", "Unattended-Upgrade": "1"},
        "timer_enabled": True,
    }
    sshd = facts["sshd"]
    # The Include comes first, so its "no" wins over the later "yes"; the Match block is noticed.
    assert sshd["settings"]["passwordauthentication"] == "no"
    assert sshd["settings"]["kbdinteractiveauthentication"] == "no"
    assert sshd["settings"]["port"] == ["22"] and sshd["has_match"] is True
    assert facts["wireguard"] == {
        "tool": True,
        "configs": ["wg0"],
        "interfaces": [{"name": "wg0", "up": True}],
    }
    assert "c2VjcmV0" not in json.dumps(facts)  # WireGuard keys never leave the host
    assert facts["processes"] == ["crowdsec", "crowdsec-firewall-bouncer", "fail2ban"]  # not sshd
    assert facts["fail2ban"] == {"installed": True, "enabled": True}
    assert facts["backup"]["last_ok"] == "2026-10-30T03:31:00+00:00"
    assert facts["backup"]["timer_enabled"] is False


def test_posture_on_a_bare_box(tmp_path: Path) -> None:
    posture = _load("host_audit_posture", "posture.py")
    facts = posture.collect(tmp_path, tmp_path / "proc")
    assert facts["unattended"]["installed"] is None  # no dpkg: not Debian or Ubuntu
    assert facts["fail2ban"] == {"installed": None, "enabled": False}
    assert facts["sshd"] == {"found": False, "settings": {}}
    assert facts["wireguard"] == {"tool": False, "configs": [], "interfaces": []}
    assert facts["processes"] == [] and facts["backup"]["last_ok"] is None
    assert facts["mesh"] == {
        "tailscale": {"tool": False, "config": False},
        "headscale": {"tool": False, "config": False},
        "nebula": {"tool": False, "config": False},
    }


def test_posture_sees_tunnels_by_name_and_path_only(tmp_path: Path) -> None:
    posture = _load("host_audit_posture", "posture.py")
    host, proc = _fake_host(tmp_path)
    secret = "dG9wc2VjcmV0"
    (host / "usr/sbin").mkdir(parents=True)
    (host / "usr/sbin/tailscaled").touch()
    _write(host, "var/lib/tailscale/tailscaled.state", f'{{"_machinekey": "{secret}"}}\n')
    _write(host, "etc/headscale/config.yaml", f"noise:\n  private_key: {secret}\n")
    _write(host, "etc/nebula/config.yml", f"pki:\n  key: {secret}\n")
    _write(host, "etc/nebula/host.key", f"{secret}\n")
    _write(proc, "50/comm", "tailscaled\n")
    _write(proc, "51/comm", "headscale\n")
    _write(proc, "52/comm", "nebula\n")
    facts = posture.collect(host, proc)
    assert facts["mesh"] == {
        "tailscale": {"tool": True, "config": True},
        "headscale": {"tool": False, "config": True},
        "nebula": {"tool": False, "config": True},
    }
    assert {"tailscaled", "headscale", "nebula"} <= set(facts["processes"])
    assert secret not in json.dumps(facts)  # those files hold keys: never opened


def test_posture_finds_nebula_under_either_config_name(tmp_path: Path) -> None:
    posture = _load("host_audit_posture", "posture.py")
    _write(tmp_path, "etc/nebula/config.yaml", "x")  # the quick start's name
    assert posture.collect(tmp_path, tmp_path / "proc")["mesh"]["nebula"]["config"] is True


def test_control_runs_posture_only_when_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOST_AUDIT_TOKEN", "t0ken")
    control = _load("host_audit_control_posture", "control.py")
    assert "posture" in control.RUNNERS and "posture" not in control.TOOLS


def _facts(**inside: Any) -> Facts:
    return Facts(inside=inside, outside={"port": 22, "banner": ""})


def test_evaluators_backups_crowdsec_diun_patches() -> None:
    fresh = (utcnow() - timedelta(hours=3)).isoformat()
    old = (utcnow() - timedelta(days=4)).isoformat()
    assert EVALUATORS["backups"](_facts(backup={"last_ok": fresh}))[0] == "on"
    status, detail, _ = EVALUATORS["backups"](_facts(backup={"last_ok": old}))
    assert status == "off" and "4 days ago" in detail
    assert EVALUATORS["backups"](_facts(backup={"timer_enabled": True}))[0] == "unknown"
    assert EVALUATORS["backups"](_facts(backup={}))[0] == "off"

    both = ["crowdsec", "crowdsec-firewall-bouncer"]
    assert EVALUATORS["crowdsec"](_facts(processes=both))[0] == "on"
    status, detail, _ = EVALUATORS["crowdsec"](_facts(processes=["crowdsec"]))
    assert status == "off" and "blocks nobody" in detail
    assert EVALUATORS["diun"](_facts(processes=["diun"]))[0] == "on"
    assert EVALUATORS["diun"](_facts(processes=[]))[0] == "off"

    on = {"installed": True, "periodic": {"Unattended-Upgrade": "1"}, "timer_enabled": True}
    assert EVALUATORS["auto_patches"](_facts(unattended=on))[0] == "on"
    off = {**on, "periodic": {"Unattended-Upgrade": "0"}}
    assert EVALUATORS["auto_patches"](_facts(unattended=off))[0] == "off"
    assert EVALUATORS["auto_patches"](_facts(unattended={**on, "installed": False}))[0] == "off"
    assert EVALUATORS["auto_patches"](_facts(unattended={"installed": None}))[0] == "unknown"

    # No inside facts at all (host-audit not set up): unknown, never on.
    for pid in ("backups", "crowdsec", "diun", "auto_patches"):
        status, detail, _ = EVALUATORS[pid](Facts())
        assert status == "unknown" and "Inside checks" in detail


def test_evaluator_fail2ban() -> None:
    check = EVALUATORS["fail2ban"]
    ready = {"installed": True, "enabled": True}
    status, detail, _ = check(_facts(processes=["fail2ban"], fail2ban=ready))
    assert status == "on" and "running" in detail and "boot" not in detail
    status, detail, _ = check(_facts(processes=["fail2ban"], fail2ban={**ready, "enabled": False}))
    assert status == "on" and "isn't set to start at boot" in detail
    status, detail, _ = check(_facts(processes=[], fail2ban=ready))
    assert status == "off" and "installed but its service isn't running" in detail
    status, detail, _ = check(_facts(processes=[], fail2ban={"installed": False, "enabled": False}))
    assert status == "off" and "isn't installed" in detail
    assert check(_facts(processes=[]))[0] == "off"  # no dpkg facts at all: not installed
    # CrowdSec does the same job: one is enough, so its absence is no problem.
    both = check(_facts(processes=["crowdsec", "crowdsec-firewall-bouncer"], fail2ban={}))
    assert both[0] == "not_used"
    assert check(_facts(processes=["crowdsec", "fail2ban"], fail2ban=ready))[0] == "on"
    status, detail, _ = check(Facts())  # host-audit not set up: unknown, never on
    assert status == "unknown" and "Inside checks" in detail
    p = BY_ID["fail2ban"]
    assert p.inside and not p.outside and not p.local_only and not p.alternative_to
    assert "fail2ban" in verifiable_ids(True) and "fail2ban" not in verifiable_ids(False)
    assert all(s.cmd for s in p.steps) and "apt install -y fail2ban" in p.steps[0].cmd


def test_evaluators_ssh() -> None:
    keys = EVALUATORS["ssh_keys_only"]
    offered = Facts(
        outside={"port": 22, "banner": "SSH-2.0-x", "methods": ["publickey", "password"]}
    )
    assert keys(offered)[0] == "off"
    only_keys = Facts(outside={"port": 22, "banner": "SSH-2.0-x", "methods": ["publickey"]})
    assert keys(only_keys)[0] == "on"
    pam = {"found": True, "settings": {"passwordauthentication": "no", "usepam": "yes"}}
    status, detail, _ = keys(Facts(inside={"sshd": pam}, outside={"skipped": "no domain"}))
    assert status == "off" and "keyboard-interactive" in detail  # kbd-interactive via PAM
    closed = {**pam, "settings": {**pam["settings"], "kbdinteractiveauthentication": "no"}}
    assert keys(Facts(inside={"sshd": closed}, outside={"skipped": "no domain"}))[0] == "on"
    assert keys(Facts(outside={"port": 2222, "banner": ""}))[0] == "unknown"

    crypto = EVALUATORS["ssh_crypto"]
    weak = {"kex": {"broken": ["diffie-hellman-group1-sha1"], "weak": []}}
    status, detail, _ = crypto(Facts(outside={"banner": "x", "ssh_audit": {"weak": weak}}))
    assert status == "off" and "group1" in detail
    assert crypto(Facts(outside={"banner": "x", "ssh_audit": {"weak": {}}}))[0] == "on"
    assert crypto(Facts(outside={"banner": "x", "ssh_audit_error": "timed out"}))[0] == "unknown"
    assert crypto(Facts(outside={"skipped": "localhost"}))[0] == "unknown"

    wg = EVALUATORS["ssh_wireguard"]
    assert wg(Facts(outside={"port": 22, "banner": "SSH-2.0-x"}))[0] == "off"
    assert wg(Facts(outside={"port": 22, "banner": ""}))[0] == "on"
    up = {"tool": True, "interfaces": [{"name": "wg0", "up": True}]}
    status, detail, _ = wg(Facts(inside={"wireguard": up}, outside={"skipped": "localhost"}))
    assert status == "unknown" and "wg0" in detail  # tunnel up, but SSH's reach not checked
    down = {"tool": True, "interfaces": []}
    assert wg(Facts(inside={"wireguard": down}, outside={"skipped": "x"}))[0] == "off"


def _boxes(procs: list[str], wg_up: bool = False, **mesh: dict[str, bool]) -> dict[str, Any]:
    iface = [{"name": "wg0", "up": True}] if wg_up else []
    return {
        "wireguard": {"tool": wg_up, "configs": [], "interfaces": iface},
        "processes": procs,
        "mesh": mesh,
    }


SSH_OPEN = {"port": 22, "banner": "SSH-2.0-x"}
SSH_CLOSED = {"port": 22, "banner": ""}
NO_LOOK = {"skipped": "localhost"}
ALTERNATIVES = ("ssh_tailscale", "ssh_headscale", "ssh_nebula")


def test_alternatives_are_offered_as_alternatives_to_wireguard() -> None:
    for pid in ALTERNATIVES:
        p = BY_ID[pid]
        assert p.kind == "harden" and p.alternative_to == "ssh_wireguard" and p.steps
        assert p.inside and not p.outside  # processes can only be seen on the local box
        assert not p.local_only and not p.ram  # never part of SecFlash's stack
        assert "public internet" in p.name
    assert "not_used" in STATUSES
    assert not any(p.alternative_to for p in REGISTRY if p.id not in ALTERNATIVES)
    assert "one tunnel is enough" in BY_ID["ssh_wireguard"].what.lower()
    # Who runs the control side, in plain words, on each card.
    assert "Tailscale hosts" in BY_ID["ssh_tailscale"].what
    assert "self-hosted" in BY_ID["ssh_headscale"].what
    assert "fully self-run" in BY_ID["ssh_nebula"].what.lower()


def test_alternative_steps_match_each_projects_docs() -> None:
    cmds = {p: " && ".join(s.cmd for s in BY_ID[p].steps) for p in ALTERNATIVES}
    assert "curl -fsSL https://tailscale.com/install.sh | sh" in cmds["ssh_tailscale"]
    assert "sudo tailscale up" in cmds["ssh_tailscale"]
    assert "tailscale0" in cmds["ssh_tailscale"]
    assert "releases/download/v${HEADSCALE_VERSION}/headscale_" in cmds["ssh_headscale"]
    assert "/etc/headscale/config.yaml" in cmds["ssh_headscale"]
    assert "preauthkeys create --user <USER_ID>" in cmds["ssh_headscale"]
    assert "--login-server <YOUR_HEADSCALE_URL>" in cmds["ssh_headscale"]
    assert "tailscale0" in cmds["ssh_headscale"]
    assert "nebula-cert ca" in cmds["ssh_nebula"] and "nebula-cert sign" in cmds["ssh_nebula"]
    assert "-networks" in cmds["ssh_nebula"] and " -ip " not in cmds["ssh_nebula"]  # deprecated
    assert "/etc/nebula/config.yml" in cmds["ssh_nebula"]  # the name nebula.service starts
    assert "nebula1" in cmds["ssh_nebula"]
    # Nebula's example firewall has no SSH rule: closing the port without one locks you out.
    labels = " ".join(s.label for s in BY_ID["ssh_nebula"].steps)
    assert "port: 22" in labels
    # The port is only closed once the tunnel works, the same order as WireGuard.
    for pid in ALTERNATIVES:
        last = BY_ID[pid].steps[-1]
        assert last.label.startswith("After") and "ufw delete allow 22/tcp" in last.cmd


def test_the_ufw_guide_ends_with_ssh_limited_and_the_tunnels_delete_its_rule() -> None:
    first, _, last = BY_ID["ufw"].steps
    # SSH has a rule of its own, the one the last step and every tunnel's close step delete.
    assert first.cmd.startswith("sudo ufw allow 22/tcp &&") and "port 80,443" in first.cmd
    assert "22," not in first.cmd
    assert last.cmd.endswith("&& sudo ufw delete allow 22/tcp")
    assert 'allow from "${SSH_CLIENT%% *}" to any port 22' in last.cmd
    assert "web console" in last.label
    for pid in ("ssh_wireguard", *ALTERNATIVES):
        assert BY_ID[pid].steps[-1].cmd.endswith("sudo ufw delete allow 22/tcp")


def test_a_box_with_wireguard_is_not_flagged_for_lacking_the_others() -> None:
    inside = _boxes([], wg_up=True)
    for outside_facts in (SSH_CLOSED, NO_LOOK):
        for pid in ALTERNATIVES:
            status, detail, _ = EVALUATORS[pid](Facts(inside=inside, outside=outside_facts))
            assert status == "not_used" and "WireGuard (wg0)" in detail
    assert EVALUATORS["ssh_wireguard"](Facts(inside=inside, outside=SSH_CLOSED))[0] == "on"


def test_a_box_with_tailscale_is_not_flagged_for_lacking_wireguard() -> None:
    inside = _boxes(["tailscaled"], tailscale={"tool": True, "config": True})
    wg = EVALUATORS["ssh_wireguard"]
    for outside_facts in (SSH_CLOSED, NO_LOOK, SSH_OPEN):
        status, detail, _ = wg(Facts(inside=inside, outside=outside_facts))
        assert status == "not_used" and "Tailscale" in detail
    assert EVALUATORS["ssh_nebula"](Facts(inside=inside, outside=SSH_CLOSED))[0] == "not_used"


@pytest.mark.parametrize(
    ("pid", "proc", "label"),
    [
        ("ssh_tailscale", "tailscaled", "Tailscale"),
        ("ssh_headscale", "headscale", "Headscale"),
        ("ssh_nebula", "nebula", "Nebula"),
    ],
)
def test_an_alternative_in_use_is_judged_by_whether_ssh_is_public(
    pid: str, proc: str, label: str
) -> None:
    check = EVALUATORS[pid]
    status, detail, ev = check(Facts(inside=_boxes([proc]), outside=SSH_CLOSED))
    assert status == "on" and label in detail and ev["running"] is True
    status, detail, _ = check(Facts(inside=_boxes([proc]), outside=SSH_OPEN))
    assert status == "off" and "still answers" in detail
    status, detail, _ = check(Facts(inside=_boxes([proc]), outside=NO_LOOK))
    assert status == "unknown" and "localhost" in detail  # never on as a guess


def test_no_tunnel_at_all_warns_once_on_wireguard() -> None:
    inside = _boxes([])
    assert EVALUATORS["ssh_wireguard"](Facts(inside=inside, outside=SSH_OPEN))[0] == "off"
    for pid in ALTERNATIVES:
        status, detail, _ = EVALUATORS[pid](Facts(inside=inside, outside=SSH_OPEN))
        assert status == "not_used" and "one tunnel is enough" in detail


def test_an_alternative_installed_but_stopped_is_off() -> None:
    inside = _boxes([], nebula={"tool": True, "config": True})
    status, detail, ev = EVALUATORS["ssh_nebula"](Facts(inside=inside, outside=SSH_OPEN))
    assert status == "off" and "isn't running" in detail and ev["installed"] is True


def test_ssh_already_closed_needs_no_alternative() -> None:
    status, detail, _ = EVALUATORS["ssh_tailscale"](Facts(inside=_boxes([]), outside=SSH_CLOSED))
    assert status == "not_used" and "doesn't answer" in detail


def test_alternatives_without_inside_facts_say_unknown() -> None:
    for pid in ALTERNATIVES:
        status, detail, _ = EVALUATORS[pid](Facts(inside=None, outside=SSH_OPEN))
        assert status == "unknown" and "Inside checks" in detail


def test_headscale_card_says_what_verify_cannot_tell() -> None:
    # A box that joins Headscale elsewhere runs only the Tailscale client.
    client = Facts(inside=_boxes(["tailscaled"]), outside=SSH_CLOSED)
    status, detail, _ = EVALUATORS["ssh_headscale"](client)
    assert status == "not_used" and "same client" in detail
    # The control server alone doesn't put this box on the mesh.
    server = Facts(inside=_boxes(["headscale"]), outside=SSH_OPEN)
    status, detail, _ = EVALUATORS["ssh_headscale"](server)
    assert status == "off" and "Tailscale client" in detail
    both = Facts(inside=_boxes(["headscale", "tailscaled"]), outside=SSH_OPEN)
    assert "Tailscale client" not in EVALUATORS["ssh_headscale"](both)[1]


def test_verifying_only_an_alternative_still_looks_from_outside(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    monkeypatch.setattr(hostaudit, "run_posture", lambda: _boxes(["tailscaled"]))
    monkeypatch.setattr(verify_job, "gather_outside", lambda server, crypto: SSH_OPEN)
    local = Server(name="This server", host="localhost", is_local=True)
    facts = verify_job.gather(local, ["ssh_tailscale"])
    assert EVALUATORS["ssh_tailscale"](facts)[0] == "off"
    remote = Server(name="Web", host="web.example.com", is_local=False)
    assert verify_job.gather(remote, ["ssh_tailscale"]).outside == {}


def test_ssh_audit_parses_real_output() -> None:
    weak = json.loads((FIXTURES / "weak.json").read_text())
    findings = {f.check_id: f for f in sshaudit.findings(weak, "box", 22)}
    assert set(findings) == {
        "server.ssh_audit.kex",
        "server.ssh_audit.cipher",
        "server.ssh_audit.mac",
    }
    assert all(f.severity == "medium" for f in findings.values())
    assert findings["server.ssh_audit.cipher"].evidence["broken"] == ["3des-cbc"]
    assert "Ciphers -3des-cbc" in findings["server.ssh_audit.cipher"].fix
    # A stock Ubuntu 24.04 sshd: only ssh-audit's stricter fails (NIST curves, hmac-sha1).
    stock = json.loads((FIXTURES / "ubuntu_default.json").read_text())
    stock_findings = sshaudit.findings(stock, "box", 22)
    assert {f.check_id for f in stock_findings} == {"server.ssh_audit.kex", "server.ssh_audit.mac"}
    assert all(f.severity == "info" for f in stock_findings)
    assert "ecdh-sha2-nistp256" in sshaudit.weak_algorithms(stock)["kex"]["weak"]


def test_ssh_audit_runs_against_a_fake_server(allow_local: None) -> None:
    with fake_ssh(
        ["diffie-hellman-group1-sha1", "curve25519-sha256"],
        ["ssh-ed25519"],
        ["3des-cbc", "aes256-gcm@openssh.com"],
        ["hmac-md5", "hmac-sha2-256-etm@openssh.com"],
    ) as port:
        result = outside.AuditResult()
        outside.add_ssh_audit(result, "box", "127.0.0.1", port)
    ids = {f.check_id: f.severity for f in result.findings}
    assert ids == {
        "server.ssh_audit.kex": "medium",
        "server.ssh_audit.cipher": "medium",
        "server.ssh_audit.mac": "medium",
    }
    assert result.data["ssh_audit"]["weak"]["enc"]["broken"] == ["3des-cbc"]


def test_ssh_audit_failure_is_noted_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(addr: str, port: int) -> dict[str, Any]:
        raise sshaudit.SshAuditError("ssh-audit gave no result: timeout")

    monkeypatch.setattr(outside, "ssh_algorithms", broken)
    result = outside.AuditResult()
    outside.add_ssh_audit(result, "box", "203.0.113.5", 22)
    assert result.findings == [] and "timeout" in result.data["ssh_audit_error"]


def test_api_lists_protections_per_server(db: Session) -> None:
    c = client()
    setup_admin(c)
    servers = c.get("/api/servers").json()
    local = servers[0]
    items = {p["id"]: p for p in c.get(f"/api/servers/{local['id']}/protections").json()}
    assert items["rate_limit"]["status"] == "unavailable" and not items["rate_limit"]["verifiable"]
    assert "caddy-ratelimit" in items["rate_limit"]["detail"]
    assert items["crowdsec"]["status"] == "unknown" and items["crowdsec"]["verifiable"]
    assert any("COMPOSE_PROFILES" in s["cmd"] for s in items["crowdsec"]["steps"])
    assert items["ssh_keys_only"]["checks"] == "inside and outside"

    remote = c.post("/api/servers", json={"name": "Web", "host": "web.example.com"}).json()
    items = {p["id"]: p for p in c.get(f"/api/servers/{remote['id']}/protections").json()}
    assert items["crowdsec"]["status"] == "not_applicable"
    assert items["auto_patches"]["status"] == "not_applicable"
    assert items["ssh_keys_only"]["checks"] == "outside" and items["ssh_keys_only"]["verifiable"]
    assert (
        c.post(
            f"/api/servers/{remote['id']}/protections/verify", json={"ids": ["auto_patches"]}
        ).status_code
        == 422
    )
    assert (
        c.post(
            f"/api/servers/{remote['id']}/protections/verify", json={"ids": ["nope"]}
        ).status_code
        == 422
    )


def test_verify_runs_as_a_job_and_stores_status(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    fresh = (utcnow() - timedelta(hours=2)).isoformat()
    monkeypatch.setattr(
        hostaudit,
        "run_posture",
        lambda: {
            "unattended": {"installed": True, "periodic": {}, "timer_enabled": True},
            "sshd": {"found": True, "settings": {"passwordauthentication": "no"}},
            "wireguard": {"tool": False, "configs": [], "interfaces": []},
            "processes": ["diun"],
            "backup": {"last_ok": fresh, "timer_enabled": True},
        },
    )
    c = client()
    setup_admin(c)
    member, _ = invite_user(c)
    local = c.get("/api/servers").json()[0]  # host localhost: the outside part is skipped
    url = f"/api/servers/{local['id']}/protections"
    r = member.post(url + "/verify", json={})  # members may: Verify only reads
    assert r.status_code == 202
    queued = {p["id"]: p for p in r.json()}
    assert queued["diun"]["verifying"] and not queued["rate_limit"]["verifying"]
    assert c.post(url + "/verify", json={"ids": ["diun"]}).status_code == 409

    while run_one(db):
        pass
    items = {p["id"]: p for p in c.get(url).json()}
    assert items["diun"]["status"] == "on" and items["diun"]["verified_at"]
    assert items["crowdsec"]["status"] == "off"
    assert items["backups"]["status"] == "on"
    assert items["auto_patches"]["status"] == "off"  # installed but not switched on
    assert items["ssh_crypto"]["status"] == "unknown"
    assert "SECFLASH_BASE_URL" in items["ssh_crypto"]["detail"]
    assert items["ssh_tailscale"]["status"] == "not_used"  # stored and served like any status
    assert items["ssh_tailscale"]["checks"] == "inside and outside"
    assert items["ssh_tailscale"]["alternative_to"] == "ssh_wireguard"
    assert not any(p["verifying"] for p in items.values())
    assert c.post(url + "/verify", json={"ids": ["diun"]}).status_code == 202  # free again

    server = db.get(Server, local["id"])
    assert server is not None
    posture = _posture(db, server)
    mcp_items = {p["id"]: p for p in posture["protections"]}
    assert mcp_items["diun"]["status"] == "on" and mcp_items["diun"]["verified_at"]
    assert mcp_items["ssh_nebula"]["alternative_to"] == "ssh_wireguard"


def test_verify_without_host_audit_says_so(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: False)
    server = Server(name="This server", host="localhost", is_local=True)
    db.add(server)
    db.commit()
    c = client()
    setup_admin(c)
    assert (
        c.post(f"/api/servers/{server.id}/protections/verify", json={"ids": ["diun"]}).status_code
        == 202
    )
    while run_one(db):
        pass
    row = db.query(ServerProtection).filter_by(server_id=server.id, protection_id="diun").one()
    db.refresh(row)
    assert row.status == "unknown" and "Inside checks" in row.detail


def test_remote_verify_looks_from_outside(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(verify_job, "resolve_checked", lambda host, port: ["203.0.113.7"])
    monkeypatch.setattr(outside, "ssh_banner", lambda a, p: "SSH-2.0-OpenSSH_9.6")
    monkeypatch.setattr(outside, "ssh_auth_methods", lambda a, p: ["publickey"])
    monkeypatch.setattr(outside, "ssh_algorithms", lambda a, p: {"kex": [], "cves": []})
    called: list[str] = []
    monkeypatch.setattr(hostaudit, "run_posture", lambda: called.append("x") or {})
    c = client()
    setup_admin(c)
    sid = c.post("/api/servers", json={"name": "Web", "host": "web.example.com"}).json()["id"]
    assert c.post(f"/api/servers/{sid}/protections/verify", json={}).status_code == 202
    while run_one(db):
        pass
    items = {p["id"]: p for p in c.get(f"/api/servers/{sid}/protections").json()}
    assert items["ssh_keys_only"]["status"] == "on"
    assert items["ssh_crypto"]["status"] == "on"
    assert items["ssh_wireguard"]["status"] == "off"  # SSH still answers from the internet
    assert items["crowdsec"]["status"] == "not_applicable" and called == []  # never inside
    for pid in ALTERNATIVES:  # no way to see a process from outside: never a guess
        assert items[pid]["status"] == "not_applicable" and not items[pid]["verifiable"]
        assert items[pid]["alternative_to"] == "ssh_wireguard" and items[pid]["steps"]
        assert items[pid]["checks"] == ""
    assert items["ssh_wireguard"]["alternative_to"] == ""


def test_the_restore_test_hands_every_backup_setting_to_restic() -> None:
    # set -a, as backup.sh exports them: a B2 or S3 repository needs its keys too.
    cmd = BY_ID["backups"].test_steps[0].cmd
    assert "set -a && . infra/backup/backup.env && set +a" in cmd
