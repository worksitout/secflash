"""Tests for turning host-audit's inventory into server findings: reboot needed, end of life, disk
and memory, container settings (SecFlash's own containers aren't blamed for what they need), the
ports table (inside against what answers from outside), accounts and new SSH keys.

Uses: worker.jobs.server.machine, core.os_eol. Used by: pytest.
"""

from datetime import date
from typing import Any

from core.findings import Severity
from core.os_eol import end_of_life
from worker.jobs.server import machine

HOST = "box.example"
TODAY = date(2026, 11, 5)
KEY_A = {"user": "root", "type": "ssh-ed25519", "fingerprint": "SHA256:aaa"}
KEY_B = {"user": "root", "type": "ssh-ed25519", "fingerprint": "SHA256:bbb"}


def _container(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "id": "abc",
        "name": "app-1",
        "image": "app:1",
        "running": True,
        "restart_count": 0,
        "oom_killed": False,
        "privileged": False,
        "network_host": False,
        "pid_host": False,
        "runs_as_root": False,
        "memory_limit_mb": 256,
        "docker_socket": False,
        "host_root": False,
        "log_rotation": True,
        "cap_add": [],
        "published": [],
    }
    return {**base, **over}


def _raw(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "health": {"memory": {"used_pct": 40}, "disks": [], "oom_kills": 0},
        "listeners": [],
        "kernel": {"running": "6.8.0-1", "newest": "6.8.0-1", "reboot_needed": False},
        "os": {"id": "ubuntu", "version_id": "24.04"},
        "containers": {"data_found": True, "containers": []},
        "accounts": {
            "readable": True,
            "uid0_extra": [],
            "empty_password": [],
            "login_users": ["root"],
            "admin_groups": {},
            "nopasswd": [],
            "ssh_keys": [],
        },
    }
    return {**base, **over}


def _run(raw: dict[str, Any], **kw: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    findings, data = machine.findings_from_inventory(raw, HOST, today=TODAY, **kw)
    return {f.check_id: f for f in findings}, data


def test_a_clean_box_has_no_findings() -> None:
    assert _run(_raw())[0] == {}


def test_reboot_needed_names_both_kernels() -> None:
    kernel = {"running": "6.8.0-45", "newest": "6.8.0-100", "reboot_needed": True}
    found, data = _run(_raw(kernel=kernel))
    f = found["server.reboot_needed"]
    assert f.severity == Severity.medium and "6.8.0-45" in f.summary and "6.8.0-100" in f.summary
    assert data["kernel"] == kernel


def test_end_of_life_table_knows_ubuntu_and_debian_and_not_others() -> None:
    assert end_of_life("ubuntu", "24.04") == date(2029, 5, 31)
    assert end_of_life("debian", "12") == date(2028, 6, 30)
    assert end_of_life("debian", "12.5") == date(2028, 6, 30)
    assert end_of_life("arch", "1") is None


def test_an_os_past_its_end_is_critical() -> None:
    found, data = _run(_raw(os={"id": "ubuntu", "version_id": "20.04"}))
    assert found["server.os_eol"].severity == Severity.critical
    assert data["os"]["end_of_life"] == "2025-05-31"


def test_an_os_ending_within_six_months_is_medium() -> None:
    raw = _raw(os={"id": "ubuntu", "version_id": "22.04"})
    found, _ = machine.findings_from_inventory(raw, HOST, today=date(2027, 1, 15))
    assert [f.severity for f in found if f.check_id == "server.os_eol"] == [Severity.medium]


def test_an_unknown_os_has_no_end_of_life_finding() -> None:
    assert "server.os_eol" not in _run(_raw(os={"id": "arch"}))[0]


def test_full_disks_and_low_memory() -> None:
    health = {
        "memory": {"used_pct": 93},
        "oom_kills": 2,
        "disks": [
            {"mount": "/", "total_gb": 40.0, "used_pct": 96},
            {"mount": "/data", "total_gb": 40.0, "used_pct": 91},
            {"mount": "/ok", "total_gb": 40.0, "used_pct": 50},
        ],
    }
    found, data = _run(_raw(health=health))
    assert found["server.disk_full./"].severity == Severity.critical
    assert found["server.disk_full./data"].severity == Severity.medium
    assert "server.disk_full./ok" not in found
    assert found["server.memory_low"].severity == Severity.medium
    assert found["server.oom_kills"].severity == Severity.info
    assert data["health"] == health


def test_risky_containers_get_one_finding_per_setting_naming_them() -> None:
    c = [
        _container(name="a", privileged=True, docker_socket=True),
        _container(name="b", privileged=True, runs_as_root=True),
        _container(name="c", restart_count=9, oom_killed=True),
    ]
    found, data = _run(_raw(containers={"data_found": True, "containers": c}))
    assert found["server.container.privileged"].severity == Severity.medium
    assert found["server.container.privileged"].evidence["containers"] == ["a", "b"]
    assert "server.container.docker_socket" in found
    assert found["server.container.runs_as_root"].severity == Severity.info
    assert found["server.container.restarting"].severity == Severity.medium
    assert found["server.container.oom_killed"].severity == Severity.medium
    assert [row["name"] for row in data["containers"]] == ["a", "b", "c"]


def test_stopped_containers_are_listed_but_not_blamed() -> None:
    c = [_container(name="old", running=False, privileged=True, runs_as_root=True)]
    found, data = _run(_raw(containers={"data_found": True, "containers": c}))
    assert found == {}
    assert data["containers"][0]["name"] == "old"


def test_secflash_is_not_blamed_for_what_its_own_containers_need() -> None:
    c = [
        _container(name="secflash-zap-control-1", docker_socket=True),
        _container(name="secflash-host-audit-1", pid_host=True, host_root=True),
    ]
    assert _run(_raw(containers={"data_found": True, "containers": c}))[0] == {}


def test_ports_table_marks_public_firewalled_and_local() -> None:
    listeners = [
        {"address": "0.0.0.0", "port": 22, "scope": "public"},  # noqa: S104
        {"address": "0.0.0.0", "port": 8081, "scope": "public"},  # noqa: S104
        {"address": "::", "port": 9100, "scope": "public"},
        {"address": "127.0.0.1", "port": 5432, "scope": "local"},
        {"address": "10.0.0.2", "port": 7000, "scope": "private"},
    ]
    found, data = _run(_raw(listeners=listeners), answered={22, 8081})
    assert {r["port"]: r["exposure"] for r in data["ports"]} == {
        22: "public",
        5432: "local",
        7000: "private",
        8081: "public",
        9100: "firewalled",
    }
    assert found["server.port_exposed.8081"].severity == Severity.medium
    assert "server.port_exposed.22" not in found  # the SSH port is expected
    assert "server.port_exposed.9100" not in found


def test_docker_published_ports_count_and_name_their_container() -> None:
    published = [{"address": "", "port": 5000, "container_port": "5000/tcp"}]
    c = [_container(name="web-1", published=published)]
    found, data = _run(_raw(containers={"data_found": True, "containers": c}), answered={5000})
    row = data["ports"][0]
    assert row["port"] == 5000 and row["exposure"] == "public" and row["container"] == "web-1"
    assert "Docker" in found["server.port_exposed.5000"].summary


def test_with_no_outside_view_ports_stay_unknown_with_no_findings() -> None:
    listeners = [{"address": "0.0.0.0", "port": 8081, "scope": "public"}]  # noqa: S104
    found, data = _run(_raw(listeners=listeners), answered=None)
    assert data["ports"][0]["exposure"] == "unknown"
    assert found == {}


def test_a_hetzner_firewall_decides_what_is_reachable() -> None:
    listeners = [
        {"address": "0.0.0.0", "port": 443, "scope": "public"},  # noqa: S104
        {"address": "0.0.0.0", "port": 8081, "scope": "public"},  # noqa: S104
        {"address": "127.0.0.1", "port": 5432, "scope": "local"},
    ]
    found, data = _run(_raw(listeners=listeners), answered={443, 8081}, firewall_allows={443})
    assert {r["port"]: r["exposure"] for r in data["ports"]} == {
        443: "public",
        5432: "local",
        8081: "firewalled",
    }
    assert "server.port_exposed.8081" not in found  # it answered from inside the box only


def test_a_hetzner_firewall_answers_even_with_no_outside_view() -> None:
    listeners = [{"address": "0.0.0.0", "port": 8081, "scope": "public"}]  # noqa: S104
    found, data = _run(_raw(listeners=listeners), answered=None, firewall_allows={8081})
    assert data["ports"][0]["exposure"] == "public"
    assert "server.port_exposed.8081" in found


def test_public_ports_lists_what_to_probe() -> None:
    raw = _raw(
        listeners=[
            {"address": "0.0.0.0", "port": 8081, "scope": "public"},  # noqa: S104
            {"address": "127.0.0.1", "port": 5432, "scope": "local"},
        ],
        containers={
            "data_found": True,
            "containers": [
                _container(
                    published=[
                        {"address": "0.0.0.0", "port": 5000, "container_port": "5000/tcp"},  # noqa: S104
                        {"address": "127.0.0.1", "port": 3007, "container_port": "80/tcp"},
                    ]
                )
            ],
        },
    )
    assert machine.public_ports(raw) == [5000, 8081]


def test_account_problems() -> None:
    accounts = {
        "readable": True,
        "uid0_extra": ["toor"],
        "empty_password": ["guest"],
        "login_users": ["root", "toor"],
        "admin_groups": {"docker": ["deploy"], "sudo": ["alice"]},
        "nopasswd": ["alice"],
        "ssh_keys": [],
    }
    found, data = _run(_raw(accounts=accounts))
    assert found["server.account.uid0"].severity == Severity.critical
    assert found["server.account.empty_password"].severity == Severity.critical
    assert found["server.account.nopasswd"].severity == Severity.info
    assert found["server.account.docker_group"].severity == Severity.info
    assert data["accounts"]["admin_groups"]["sudo"] == ["alice"]


def test_root_itself_using_sudo_without_a_password_is_not_a_finding() -> None:
    accounts = {**_raw()["accounts"], "nopasswd": ["root"]}
    assert "server.account.nopasswd" not in _run(_raw(accounts=accounts))[0]


def test_a_new_ssh_key_since_the_last_audit_is_flagged() -> None:
    previous = {"accounts": {"ssh_keys": [KEY_A]}}
    raw = _raw(accounts={**_raw()["accounts"], "ssh_keys": [KEY_A, KEY_B]})
    found, _ = _run(raw, previous=previous)
    f = found["server.ssh_key_new"]
    assert f.severity == Severity.medium and f.evidence["keys"] == [KEY_B]


def test_the_first_audit_stays_quiet_about_ssh_keys() -> None:
    raw = _raw(accounts={**_raw()["accounts"], "ssh_keys": [KEY_A]})
    assert "server.ssh_key_new" not in _run(raw, previous={})[0]


def test_a_part_host_audit_could_not_read_is_reported_not_guessed() -> None:
    raw = _raw(containers={"error": "OSError"}, accounts={"error": "OSError"})
    found, data = _run(raw)
    assert found == {}
    assert data["inventory_errors"] == ["accounts", "containers"]
