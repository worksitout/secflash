"""Tests for host-audit's updates runner against a fake host root: which security updates wait
(dpkg's status file against apt's security lists, by Debian's version order), held packages, lists
it can't read, a box without dpkg, apt's stamps and log for the last good run, the kernel waiting
for a reboot, and that the service only runs it when asked for by name. No database.

Uses: infra/host-audit (updates.py, control.py), tests.host_watch_helpers (write, AUDIT).
Used by: pytest.
"""

import gzip
import importlib.util
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from tests.host_watch_helpers import AUDIT, write

LISTS = "var/lib/apt/lists"
SECURITY = f"{LISTS}/security.ubuntu.com_ubuntu_dists_noble-security_main_binary-amd64_Packages"
MAIN = f"{LISTS}/archive.ubuntu.com_ubuntu_dists_noble_main_binary-amd64_Packages"
STATUS = (
    "Package: openssl\nStatus: install ok installed\nArchitecture: amd64\n"
    "Version: 3.0.13-0ubuntu3.4\n\n"
    "Package: curl\nStatus: install ok installed\nArchitecture: amd64\n"
    "Version: 8.5.0-2ubuntu10.6\n\n"
    "Package: tzdata\nStatus: install ok installed\nArchitecture: all\n"
    "Version: 2025b-0ubuntu0.24.04\n\n"
    "Package: sudo\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 1.9.15p5-3ubuntu5\n\n"
    "Package: gone\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1.0\n\n"
    "Package: unattended-upgrades\nStatus: install ok installed\nArchitecture: all\nVersion: 2.9\n"
)
IN_SECURITY = (
    "Package: openssl\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.5\n\n"
    "Package: openssl\nArchitecture: i386\nVersion: 9.9\n\n"
    "Package: curl\nArchitecture: amd64\nVersion: 8.5.0-2ubuntu10.6\n\n"
    "Package: tzdata\nArchitecture: all\nVersion: 2025c-0ubuntu0.24.04\n\n"
    "Package: sudo\nArchitecture: amd64\nVersion: 1.9.15p5-3ubuntu5.1\n\n"
    "Package: gone\nArchitecture: amd64\nVersion: 2.0\n\n"
    "Package: not-here\nArchitecture: amd64\nVersion: 5.0\n"
)


@pytest.fixture
def updates() -> Any:
    """infra/host-audit/updates.py as a module, with its folder on the path for its own imports."""
    if str(AUDIT) not in sys.path:
        sys.path.insert(0, str(AUDIT))
    spec = importlib.util.spec_from_file_location("updates", AUDIT / "updates.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stamp(path: Path, when: datetime) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.utime(path, (when.timestamp(), when.timestamp()))


def _box(root: Path) -> Path:
    host = root / "host"
    write(host, "var/lib/dpkg/status", STATUS)
    write(host, SECURITY, IN_SECURITY)
    # Not a security list: a newer curl here is an ordinary update and isn't counted.
    write(host, MAIN, "Package: curl\nArchitecture: amd64\nVersion: 8.6.0-1\n")
    return host


@pytest.mark.parametrize(
    ("newer", "older"),
    [
        ("3.0.13-0ubuntu3.5", "3.0.13-0ubuntu3.4"),
        ("1:1.0-1", "9.9-1"),  # an epoch beats everything after it
        ("1.0-1", "1.0~rc1-1"),  # "~" sorts before the end
        ("1.0+deb12u2", "1.0+deb12u1"),
        ("2.10-1", "2.9-1"),  # numbers compare as numbers
        ("1.0-1ubuntu2", "1.0-1"),
        ("1.0a", "1.0"),
    ],
)
def test_debian_version_order(updates: Any, newer: str, older: str) -> None:
    assert updates.version_newer(newer, older)
    assert not updates.version_newer(older, newer)
    assert not updates.version_newer(newer, newer)


def test_waiting_security_updates_come_from_the_security_lists(
    tmp_path: Path, updates: Any
) -> None:
    out = updates.pending(_box(tmp_path))
    assert out["readable"] and out["source"] == "lists"
    assert out["count"] == 2
    assert out["packages"] == [
        {"name": "openssl", "installed": "3.0.13-0ubuntu3.4", "candidate": "3.0.13-0ubuntu3.5"},
        {
            "name": "tzdata",
            "installed": "2025b-0ubuntu0.24.04",
            "candidate": "2025c-0ubuntu0.24.04",
        },
    ]
    assert out["held"] == 1  # sudo is held: counted apart, never as waiting
    assert out["partial"] is False


def test_nothing_waiting_on_a_patched_box(tmp_path: Path, updates: Any) -> None:
    host = _box(tmp_path)
    write(host, SECURITY, "Package: openssl\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.4\n")
    out = updates.pending(host)
    assert out["readable"] and out["count"] == 0 and out["packages"] == []


def test_compressed_lists_are_read_when_there_is_a_reader(tmp_path: Path, updates: Any) -> None:
    host = _box(tmp_path)
    (host / SECURITY).unlink()
    with gzip.open(host / (SECURITY + ".gz"), "wt") as fh:
        fh.write(IN_SECURITY)
    assert updates.pending(host)["count"] == 2


def test_lz4_lists_fall_back_to_the_notifier_count_or_say_so(tmp_path: Path, updates: Any) -> None:
    host = _box(tmp_path)
    (host / SECURITY).rename(host / (SECURITY + ".lz4"))
    assert updates.pending(host) == {
        "held": 1,
        "lists_at": None,
        "readable": False,
        "why": "compressed",
    }
    write(
        host,
        "var/lib/update-notifier/updates-available",
        "\n12 updates can be applied immediately.\n"
        "5 of these updates are standard security updates.\n",
    )
    out = updates.pending(host)
    assert out["readable"] and out["source"] == "notifier" and out["count"] == 5
    assert "packages" not in out  # a count only: no names
    write(
        host,
        "var/lib/update-notifier/updates-available",
        "\n0 updates can be applied immediately.\n",
    )
    assert updates.pending(host)["count"] == 0


def test_a_box_without_dpkg_says_it_cant_read(tmp_path: Path, updates: Any) -> None:
    host = tmp_path / "host"
    (host / "var/lib/rpm").mkdir(parents=True)
    assert updates.pending(host) == {"readable": False, "why": "rpm"}
    assert updates.pending(tmp_path / "empty") == {"readable": False, "why": "no_dpkg"}


def test_no_security_lists_yet(tmp_path: Path, updates: Any) -> None:
    host = tmp_path / "host"
    write(host, "var/lib/dpkg/status", STATUS)
    out = updates.pending(host)
    assert out["readable"] is False and out["why"] == "no_lists"


def test_last_good_run_comes_from_apts_stamp(tmp_path: Path, updates: Any) -> None:
    host = tmp_path / "host"
    assert updates.last_run(host) == {
        "upgrade_ok_at": None,
        "lists_ok_at": None,
        "log": {"found": False},
    }
    ran = datetime(2026, 11, 14, 6, 25, tzinfo=UTC)
    listed = datetime(2026, 11, 16, 6, 10, tzinfo=UTC)
    _stamp(host / "var/lib/apt/periodic/upgrade-stamp", ran)
    _stamp(host / "var/lib/apt/periodic/update-stamp", datetime(2026, 11, 15, tzinfo=UTC))
    _stamp(host / "var/lib/apt/periodic/update-success-stamp", listed)
    out = updates.last_run(host)
    assert out["upgrade_ok_at"] == ran.isoformat()
    assert out["lists_ok_at"] == listed.isoformat()  # the newer of the two


def test_the_log_gives_a_verdict_and_a_count_never_a_line(tmp_path: Path, updates: Any) -> None:
    host = tmp_path / "host"
    log = "var/log/unattended-upgrades/unattended-upgrades.log"
    write(
        host,
        log,
        "2026-11-15 06:25:01,100 INFO Starting unattended upgrades script\n"
        "2026-11-15 06:25:09,100 ERROR Lock could not be acquired\n"
        "2026-11-16 06:25:01,100 INFO Starting unattended upgrades script\n"
        "2026-11-16 06:25:04,100 INFO Packages that will be upgraded: openssl\n"
        "2026-11-16 06:26:10,100 INFO All upgrades installed\n",
    )
    out = updates.last_run(host)["log"]
    assert out["found"] and out["last_run_ok"] is True and out["errors"] == 0
    assert "openssl" not in str(out)
    write(
        host,
        log,
        "2026-11-16 06:25:01,100 INFO Starting unattended upgrades script\n"
        "2026-11-16 06:25:09,100 ERROR Lock could not be acquired\n"
        "2026-11-16 06:25:10,100 ERROR dpkg was interrupted\n",
    )
    out = updates.last_run(host)["log"]
    assert out["last_run_ok"] is False and out["errors"] == 2
    write(host, log, "nothing a run would write\n")
    assert updates.last_run(host)["log"]["last_run_ok"] is None


def test_reboot_waits_since_the_new_kernels_initrd(tmp_path: Path, updates: Any) -> None:
    host, proc = tmp_path / "host", tmp_path / "proc"
    write(proc, "sys/kernel/osrelease", "6.8.0-45-generic\n")
    write(host, "boot/vmlinuz-6.8.0-45-generic", "")
    assert updates.reboot(host, proc) == {
        "running": "6.8.0-45-generic",
        "newest": "6.8.0-45-generic",
        "reboot_needed": False,
        "newest_since": None,
    }
    write(host, "boot/vmlinuz-6.8.0-48-generic", "")
    out = updates.reboot(host, proc)
    assert out["reboot_needed"] is True and out["newest_since"] is None  # no initrd: not known
    since = datetime(2026, 11, 2, 6, 30, tzinfo=UTC)
    _stamp(host / "boot/initrd.img-6.8.0-48-generic", since)
    assert updates.reboot(host, proc)["newest_since"] == since.isoformat()


def test_collect_gives_every_part_and_one_failing_part_leaves_the_rest(
    tmp_path: Path, updates: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    host, proc = _box(tmp_path), tmp_path / "proc"
    write(
        host,
        "etc/apt/apt.conf.d/20auto-upgrades",
        'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
    )
    write(host, "var/lib/secflash/backup-last-ok", "2026-11-16T02:00:11Z\n")
    out = updates.collect(host, proc)
    assert set(out) == {"unattended", "backup", "pending", "last_run", "reboot"}
    assert out["unattended"]["installed"] is True
    assert out["unattended"]["periodic"]["Unattended-Upgrade"] == "1"
    assert out["backup"]["last_ok"] == "2026-11-16T02:00:11+00:00"
    assert out["pending"]["count"] == 2

    def broken(_: Path) -> dict[str, Any]:
        raise OSError("no")

    monkeypatch.setattr(updates, "pending", broken)
    out = updates.collect(host, proc)
    assert out["pending"] == {"error": "OSError"}
    assert out["backup"]["last_ok"]


def test_the_service_runs_it_only_when_named() -> None:
    if str(AUDIT) not in sys.path:
        sys.path.insert(0, str(AUDIT))
    spec = importlib.util.spec_from_file_location(
        "host_audit_control_updates", AUDIT / "control.py"
    )
    assert spec and spec.loader
    control = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(control)
    assert "updates" in control.RUNNERS
    assert "updates" not in control.TOOLS


def test_the_image_ships_the_runner() -> None:
    dockerfile = (AUDIT.parent / "docker" / "host-audit.Dockerfile").read_text()
    assert "infra/host-audit/updates.py" in dockerfile
