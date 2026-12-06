"""Tests for host-audit's inventory reads against a fake host root: machine health, listening ports,
the kernel, the package files Trivy needs, containers from Docker's own files (never their
environment, command or labels) and accounts (never a password hash or a key comment).

Uses: infra/host-audit (inventory.py, containers.py, accounts.py, control.py). Used by: pytest.
"""

import base64
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).parent.parent
AUDIT = ROOT / "infra" / "host-audit"
SECRET = "sk_live_THIS_MUST_NEVER_LEAVE"
HASH = "$6$salt$THIS_HASH_MUST_NEVER_LEAVE"
CID = "a" * 64
OTHER = "b" * 64


def _load(name: str) -> Any:
    if str(AUDIT) not in sys.path:
        sys.path.insert(0, str(AUDIT))
    spec = importlib.util.spec_from_file_location(name, AUDIT / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def inventory() -> Any:
    return _load("inventory")


@pytest.fixture
def containers() -> Any:
    return _load("containers")


@pytest.fixture
def accounts() -> Any:
    return _load("accounts")


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _proc(root: Path) -> Path:
    proc = root / "proc"
    _write(
        proc,
        "meminfo",
        "MemTotal:        4000000 kB\nMemFree:          100000 kB\n"
        "MemAvailable:    1000000 kB\nSwapTotal:       2000000 kB\nSwapFree:        1500000 kB\n",
    )
    _write(proc, "loadavg", "0.50 1.25 2.00 1/300 4242\n")
    _write(proc, "stat", "cpu  1 2 3\ncpu0 1 2 3\ncpu1 1 2 3\nintr 5\n")
    _write(proc, "uptime", "3600.50 7000.00\n")
    _write(proc, "vmstat", "nr_free_pages 1\noom_kill 3\n")
    _write(proc, "pressure/memory", "some avg10=1.50 avg60=0 avg300=0 total=1\nfull avg10=0 x\n")
    _write(proc, "pressure/cpu", "some avg10=2.50 avg60=0 avg300=0 total=1\n")
    _write(proc, "pressure/io", "some avg10=0.25 avg60=0 avg300=0 total=1\n")
    return proc


def test_health_reads_memory_swap_load_pressure_and_oom_kills(
    tmp_path: Path, inventory: Any
) -> None:
    h = inventory.health(tmp_path / "host", _proc(tmp_path))
    assert h["memory"] == {"total_mb": 3906, "available_mb": 976, "used_pct": 75}
    assert h["swap"] == {"total_mb": 1953, "used_pct": 25}
    assert h["load"] == {"one": 0.5, "five": 1.25, "fifteen": 2.0, "cpus": 2}
    assert h["pressure"] == {"memory": 1.5, "cpu": 2.5, "io": 0.25}
    assert h["oom_kills"] == 3
    assert h["uptime_seconds"] == 3600


def test_health_lists_real_disks_once_and_skips_virtual_filesystems(
    tmp_path: Path, inventory: Any
) -> None:
    proc = _proc(tmp_path)
    host = tmp_path / "host"
    (host / "data").mkdir(parents=True)
    _write(
        proc,
        "1/mounts",
        "/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\ntmpfs /run tmpfs rw 0 0\n"
        "overlay /var/lib/docker/x overlay rw 0 0\n/dev/sdb1 /data xfs rw 0 0\n"
        "/dev/sda1 /again ext4 rw 0 0\n/dev/sdc1 /gone ext4 rw 0 0\n",
    )
    disks = inventory.health(host, proc)["disks"]
    assert [d["mount"] for d in disks] == ["/", "/data"]
    assert all(0 <= d["used_pct"] <= 100 and d["total_gb"] > 0 for d in disks)


def test_health_gives_each_container_memory_from_both_cgroup_layouts(
    tmp_path: Path, inventory: Any
) -> None:
    host = tmp_path / "host"
    _write(host, f"sys/fs/cgroup/system.slice/docker-{CID}.scope/memory.current", "104857600\n")
    _write(host, f"sys/fs/cgroup/docker/{OTHER}/memory.current", "52428800\n")
    _write(
        host,
        f"var/lib/docker/containers/{CID}/config.v2.json",
        json.dumps({"Name": "/secflash-api-1"}),
    )
    rows = inventory.health(host, _proc(tmp_path))["containers"]
    assert {"name": "secflash-api-1", "memory_mb": 100} in rows
    assert {"name": OTHER[:12], "memory_mb": 50} in rows


def test_health_with_nothing_readable_gives_empty_parts_never_an_error(
    tmp_path: Path, inventory: Any
) -> None:
    h = inventory.health(tmp_path / "nohost", tmp_path / "noproc")
    assert h["memory"] is None and h["oom_kills"] is None
    assert h["disks"] == [] and h["containers"] == []


def test_listeners_decodes_v4_and_v6_and_only_listening_sockets(
    tmp_path: Path, inventory: Any
) -> None:
    proc = tmp_path / "proc"
    head = "  sl  local_address rem_address   st\n"
    _write(
        proc,
        "1/net/tcp",
        head + "   0: 00000000:0016 00000000:0000 0A x\n"  # 0.0.0.0:22 listening
        "   1: 0100007F:1F90 00000000:0000 0A x\n"  # 127.0.0.1:8080 listening
        "   2: 0101A8C0:0050 00000000:0000 0A x\n"  # 192.168.1.1:80 listening
        "   3: 00000000:0BB8 0100007F:D431 01 x\n",  # established, not listening
    )
    _write(
        proc,
        "1/net/tcp6",
        head + "   0: 00000000000000000000000000000000:01BB "
        "00000000000000000000000000000000:0000 0A x\n"  # [::]:443 listening
        "   1: 00000000000000000000000001000000:2382 "
        "00000000000000000000000000000000:0000 0A x\n",  # [::1]:9090 listening
    )
    assert inventory.listeners(proc) == [
        {"address": "0.0.0.0", "port": 22, "scope": "public"},  # noqa: S104
        {"address": "192.168.1.1", "port": 80, "scope": "private"},
        {"address": "::", "port": 443, "scope": "public"},
        {"address": "127.0.0.1", "port": 8080, "scope": "local"},
        {"address": "::1", "port": 9090, "scope": "local"},
    ]


def test_collect_includes_the_hostname(tmp_path: Path, inventory: Any) -> None:
    host = tmp_path / "host"
    _write(host, "etc/hostname", "ubuntu-box\n")
    assert inventory.collect(host, _proc(tmp_path))["hostname"] == "ubuntu-box"


def test_kernel_says_a_reboot_is_needed_when_a_newer_one_is_installed(
    tmp_path: Path, inventory: Any
) -> None:
    host, proc = tmp_path / "host", tmp_path / "proc"
    _write(proc, "sys/kernel/osrelease", "6.8.0-45-generic\n")
    _write(host, "boot/vmlinuz-6.8.0-45-generic", "")
    _write(host, "boot/vmlinuz-6.8.0-100-generic", "")
    assert inventory.kernel(host, proc) == {
        "running": "6.8.0-45-generic",
        "newest": "6.8.0-100-generic",
        "reboot_needed": True,
    }


def test_kernel_up_to_date_and_kernel_unknown(tmp_path: Path, inventory: Any) -> None:
    host, proc = tmp_path / "host", tmp_path / "proc"
    _write(proc, "sys/kernel/osrelease", "6.8.0-45-generic\n")
    assert inventory.kernel(host, proc)["reboot_needed"] is None  # nothing readable in /boot
    _write(host, "boot/vmlinuz-6.8.0-45-generic", "")
    assert inventory.kernel(host, proc)["reboot_needed"] is False


def test_package_files_returns_the_four_files_trivy_needs(tmp_path: Path, inventory: Any) -> None:
    host = tmp_path / "host"
    _write(host, "etc/os-release", 'ID=ubuntu\nVERSION_ID="24.04"\n')
    _write(host, "etc/lsb-release", "DISTRIB_ID=Ubuntu\n")
    _write(host, "var/lib/dpkg/status", "Package: openssl\n")
    out = inventory.package_files(host)
    assert out == {
        "supported": True,
        "files": {
            "etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\n',
            "etc/lsb-release": "DISTRIB_ID=Ubuntu\n",
            "var/lib/dpkg/status": "Package: openssl\n",
        },
    }


def test_package_files_on_a_box_without_dpkg_says_unsupported(
    tmp_path: Path, inventory: Any
) -> None:
    assert inventory.package_files(tmp_path) == {"supported": False, "files": {}}


def _container(host: Path, cid: str, config: dict[str, Any], hostconfig: dict[str, Any]) -> None:
    _write(host, f"var/lib/docker/containers/{cid}/config.v2.json", json.dumps(config))
    _write(host, f"var/lib/docker/containers/{cid}/hostconfig.json", json.dumps(hostconfig))


def _risky(host: Path) -> None:
    _container(
        host,
        CID,
        {
            "Name": "/risky",
            "RestartCount": 7,
            "State": {"Running": True, "OOMKilled": True},
            "Config": {
                "Image": "example/app:1",
                "User": "",
                "Env": [f"STRIPE_KEY={SECRET}"],
                "Cmd": ["serve", f"--token={SECRET}"],
                "Labels": {"token": SECRET},
            },
            "MountPoints": {"/host": {"Source": "/", "Destination": "/host"}},
        },
        {
            "Privileged": True,
            "NetworkMode": "host",
            "PidMode": "host",
            "Memory": 0,
            "Binds": ["/var/run/docker.sock:/var/run/docker.sock"],
            "PortBindings": {
                "5432/tcp": [{"HostIp": "", "HostPort": "5432"}],
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
            },
            "LogConfig": {"Type": "json-file", "Config": {}},
            "CapAdd": ["SYS_ADMIN"],
        },
    )


def test_containers_reports_the_risky_settings(tmp_path: Path, containers: Any) -> None:
    host = tmp_path / "host"
    _risky(host)
    out = containers.collect(host)
    assert out["data_found"] is True
    c = out["containers"][0]
    assert c["name"] == "risky" and c["image"] == "example/app:1"
    assert c["running"] is True and c["restart_count"] == 7
    assert c["oom_killed"] is True
    assert c["privileged"] is True and c["network_host"] is True and c["pid_host"] is True
    assert c["runs_as_root"] is True and c["memory_limit_mb"] is None
    assert c["docker_socket"] is True and c["host_root"] is True
    assert c["log_rotation"] is False and c["cap_add"] == ["SYS_ADMIN"]
    assert c["published"] == [
        {"address": "", "port": 5432, "container_port": "5432/tcp"},
        {"address": "127.0.0.1", "port": 8080, "container_port": "8080/tcp"},
    ]


def test_containers_never_returns_environment_command_or_labels(
    tmp_path: Path, containers: Any
) -> None:
    host = tmp_path / "host"
    _risky(host)
    text = json.dumps(containers.collect(host))
    assert SECRET not in text
    assert "THIS_MUST_NEVER_LEAVE" not in text


def test_a_well_set_container_has_none_of_the_flags(tmp_path: Path, containers: Any) -> None:
    host = tmp_path / "host"
    _container(
        host,
        OTHER,
        {
            "Name": "/calm",
            "State": {"Running": True},
            "Config": {"Image": "x", "User": "1000:1000"},
        },
        {
            "Memory": 268435456,
            "NetworkMode": "bridge",
            "LogConfig": {"Type": "json-file", "Config": {"max-size": "10m"}},
        },
    )
    c = containers.collect(host)["containers"][0]
    assert c["runs_as_root"] is False and c["memory_limit_mb"] == 256
    assert c["log_rotation"] is True and c["privileged"] is False
    assert c["docker_socket"] is False and c["host_root"] is False


def test_containers_honours_data_root_and_daemon_log_defaults(
    tmp_path: Path, containers: Any
) -> None:
    host = tmp_path / "host"
    _write(
        host,
        "etc/docker/daemon.json",
        json.dumps({"data-root": "/mnt/docker", "log-opts": {"max-size": "10m"}}),
    )
    _write(
        host,
        f"mnt/docker/containers/{CID}/config.v2.json",
        json.dumps({"Name": "/moved", "Config": {}, "State": {}}),
    )
    _write(host, f"mnt/docker/containers/{CID}/hostconfig.json", json.dumps({}))
    out = containers.collect(host)
    assert out["containers"][0]["name"] == "moved"
    assert out["containers"][0]["log_rotation"] is True  # the daemon's default rotates


def test_a_data_root_outside_the_host_is_refused(tmp_path: Path, containers: Any) -> None:
    host = tmp_path / "host"
    _write(host, "etc/docker/daemon.json", json.dumps({"data-root": "/../../outside"}))
    _write(tmp_path / "outside", f"containers/{CID}/config.v2.json", '{"Name": "/escaped"}')
    assert containers.collect(host)["containers"] == []


def test_a_box_without_docker_says_so(tmp_path: Path, containers: Any) -> None:
    assert containers.collect(tmp_path) == {"data_found": False, "containers": []}


def test_a_corrupt_container_file_is_skipped(tmp_path: Path, containers: Any) -> None:
    host = tmp_path / "host"
    _write(host, f"var/lib/docker/containers/{CID}/config.v2.json", "{not json")
    _risky_id = OTHER
    _container(host, _risky_id, {"Name": "/good", "Config": {}, "State": {}}, {})
    assert [c["name"] for c in containers.collect(host)["containers"]] == ["good"]


def _key(body: bytes = b"fake-key-bytes") -> tuple[str, str]:
    b64 = base64.b64encode(body).decode()
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode().rstrip("=")
    return b64, f"SHA256:{digest}"


def _users(host: Path) -> None:
    _write(
        host,
        "etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n"
        "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
        "alice:x:1000:1000::/home/alice:/bin/bash\n",
    )
    _write(
        host,
        "etc/shadow",
        f"root:{HASH}:19000:0:99999:7:::\ntoor::19000:0:99999:7:::\n"
        "daemon:*:19000:0:99999:7:::\nalice:!:19000:0:99999:7:::\n",
    )
    _write(host, "etc/group", "sudo:x:27:alice\ndocker:x:999:alice,deploy\nusers:x:100:\n")
    _write(
        host,
        "etc/sudoers",
        "# deploy ALL=(ALL) NOPASSWD: ALL\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
    )
    _write(host, "etc/sudoers.d/90-cloud", "alice ALL=(ALL) NOPASSWD:ALL\n")


def test_accounts_finds_extra_admins_groups_and_empty_passwords(
    tmp_path: Path, accounts: Any
) -> None:
    host = tmp_path / "host"
    _users(host)
    out = accounts.collect(host)
    assert out["uid0_extra"] == ["toor"]
    assert out["empty_password"] == ["toor"]
    assert out["login_users"] == ["root", "toor", "alice"]
    assert out["admin_groups"] == {"docker": ["alice", "deploy"], "sudo": ["alice"]}
    assert out["nopasswd"] == ["alice"]


def test_accounts_never_returns_a_password_hash(tmp_path: Path, accounts: Any) -> None:
    host = tmp_path / "host"
    _users(host)
    assert "NEVER_LEAVE" not in json.dumps(accounts.collect(host))


def test_ssh_keys_are_fingerprints_per_user_without_comments(tmp_path: Path, accounts: Any) -> None:
    host = tmp_path / "host"
    _users(host)
    b64, fp = _key()
    _write(host, "root/.ssh/authorized_keys", f"ssh-ed25519 {b64} private@comment.example\n")
    b64b, fpb = _key(b"other-key")
    _write(
        host,
        "home/alice/.ssh/authorized_keys",
        f'# a note\nno-pty,command="/bin/x y" ssh-rsa {b64b} laptop\nnot a key line\n',
    )
    keys = accounts.collect(host)["ssh_keys"]
    assert keys == [
        {"user": "alice", "type": "ssh-rsa", "fingerprint": fpb},
        {"user": "root", "type": "ssh-ed25519", "fingerprint": fp},
    ]
    assert "comment.example" not in json.dumps(keys)


def test_accounts_on_a_box_with_unreadable_files_is_empty(tmp_path: Path, accounts: Any) -> None:
    out = accounts.collect(tmp_path)
    assert out["uid0_extra"] == [] and out["ssh_keys"] == []
    assert out["readable"] is False


def test_host_audit_offers_the_new_runners_only_by_name() -> None:
    control = _load("control")
    assert {"health", "inventory", "packages"} <= set(control.RUNNERS)
    assert control.TOOLS == ("lynis", "aide")
