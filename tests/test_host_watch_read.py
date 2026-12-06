"""Tests for host-audit's watch runner against a fake host root: what each part returns, that no
password hash, key comment or file content leaves, that a part it can't read says so instead of
looking empty, and that the service only runs it when asked for by name.

Uses: infra/host-audit (watch.py, control.py), tests.host_watch_helpers. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from tests.host_watch_helpers import (
    AUDIT,
    COMMENT,
    CRON_SECRET,
    HASH,
    authorized,
    fake_box,
    key,
    listen,
    load_watch,
    write,
)


@pytest.fixture
def watch() -> Any:
    return load_watch()


def _parts(watch: Any, tmp_path: Path) -> dict[str, Any]:
    host, proc = tmp_path / "host", tmp_path / "proc"
    return dict(watch.collect(host, proc)["parts"])


def test_every_part_reads_a_small_box(tmp_path: Path, watch: Any) -> None:
    fake_box(tmp_path)
    out = watch.collect(tmp_path / "host", tmp_path / "proc")
    parts = out["parts"]
    assert out["version"] == watch.VERSION
    assert all(p["ok"] for p in parts.values()), parts
    assert parts["accounts"]["items"] == {
        "root": {"uid": "0", "shell": "/bin/bash", "password": "locked"},
        "www-data": {"uid": "33", "shell": "/usr/sbin/nologin", "password": "locked"},
        "alice": {"uid": "1000", "shell": "/bin/bash", "password": "set"},
    }
    assert parts["admin_groups"]["items"] == {"sudo:alice": ""}
    assert parts["ssh_keys"]["items"] == {f"alice {key()[1]}": "ssh-ed25519"}
    assert set(parts["sudoers"]["items"]) == {"/etc/sudoers", "/etc/sudoers.d/90-cloud"}
    assert set(parts["pam"]["items"]) == {"/etc/pam.d/sshd"}
    assert set(parts["cron"]["items"]) == {"/etc/crontab", "/var/spool/cron/crontabs/alice"}
    assert parts["preload"]["items"] == {}
    # Loopback listeners are left out: they come and go with every tool.
    assert parts["ports"]["items"] == {"0.0.0.0:22": "public", "0.0.0.0:443": "public"}  # noqa: S104


def test_nothing_secret_leaves(tmp_path: Path, watch: Any) -> None:
    fake_box(tmp_path)
    text = json.dumps(_parts(watch, tmp_path))
    for secret in (HASH, "NEVER_LEAVE", COMMENT, CRON_SECRET, "NOPASSWD", "ExecStart", key()[0]):
        assert secret not in text


def test_files_are_short_hashes_that_follow_their_content(tmp_path: Path, watch: Any) -> None:
    host, _ = fake_box(tmp_path)
    before = _parts(watch, tmp_path)["cron"]["items"]["/etc/crontab"]
    assert len(before) == watch.HASH_LENGTH and before.isalnum()
    write(host, "etc/crontab", "* * * * * root /tmp/x\n")
    assert _parts(watch, tmp_path)["cron"]["items"]["/etc/crontab"] != before


def test_admin_units_by_content_and_package_units_by_name(tmp_path: Path, watch: Any) -> None:
    host, _ = fake_box(tmp_path)
    write(host, "etc/systemd/system/app.service.d/override.conf", "[Service]\nUser=root\n")
    write(host, "usr/lib/systemd/system/apt-daily.timer", "[Timer]\n")
    write(host, "usr/lib/systemd/system/README", "not a unit\n")
    units = _parts(watch, tmp_path)["systemd"]["items"]
    assert units["/usr/lib/systemd/system/ssh.service"] == ""
    assert units["/usr/lib/systemd/system/apt-daily.timer"] == ""
    assert "/usr/lib/systemd/system/README" not in units
    assert len(units["/etc/systemd/system/app.service"]) == watch.HASH_LENGTH
    assert "/etc/systemd/system/app.service.d/override.conf" in units


def test_keys_of_every_account_with_a_home_are_read(tmp_path: Path, watch: Any) -> None:
    host, _ = fake_box(tmp_path)
    write(host, "var/www/.ssh/authorized_keys2", authorized(b"web-key"))
    write(host, "root/.ssh/authorized_keys", "# only a note\nnot a key\n")
    keys = _parts(watch, tmp_path)["ssh_keys"]["items"]
    assert set(keys) == {f"alice {key()[1]}", f"www-data {key(b'web-key')[1]}"}


def test_preload_entries_are_paths_without_comments(tmp_path: Path, watch: Any) -> None:
    host, _ = fake_box(tmp_path)
    write(host, "etc/ld.so.preload", "# note\n/usr/lib/libhide.so /opt/x.so:/opt/y.so # why\n")
    assert _parts(watch, tmp_path)["preload"]["items"] == {
        "/usr/lib/libhide.so": "",
        "/opt/x.so": "",
        "/opt/y.so": "",
    }


def test_a_part_that_cant_be_read_says_so_and_the_rest_still_read(
    tmp_path: Path, watch: Any
) -> None:
    host, proc = fake_box(tmp_path)
    (host / "etc/shadow").unlink()
    (host / "etc/shadow").mkdir()  # opening it fails, as a permission error would
    (proc / "1/net/tcp").unlink()
    parts = _parts(watch, tmp_path)
    assert parts["accounts"]["ok"] is False and "items" not in parts["accounts"]
    assert parts["accounts"]["why"].startswith("shadow")
    assert parts["ports"]["ok"] is False
    assert parts["ssh_keys"]["ok"] is True and parts["cron"]["ok"] is True


def test_an_unreadable_key_file_isnt_an_account_without_keys(tmp_path: Path, watch: Any) -> None:
    host, _ = fake_box(tmp_path)
    (host / "home/alice/.ssh/authorized_keys").unlink()
    (host / "home/alice/.ssh/authorized_keys").mkdir()
    assert _parts(watch, tmp_path)["ssh_keys"]["ok"] is False


def test_a_home_outside_the_host_root_is_never_followed(tmp_path: Path, watch: Any) -> None:
    host, _ = fake_box(tmp_path)
    write(tmp_path, "outside/.ssh/authorized_keys", authorized(b"outside"))
    with (host / "etc/passwd").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("evil:x:1001:1001::/../outside:/bin/bash\nrel:x:1002:1002::outside:/bin/sh\n")
    keys = _parts(watch, tmp_path)["ssh_keys"]["items"]
    assert set(keys) == {f"alice {key()[1]}"}


def test_too_many_items_is_unread_not_cut_short(
    tmp_path: Path, watch: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, proc = fake_box(tmp_path)
    monkeypatch.setattr(watch, "MAX_ITEMS", 2)
    write(proc, "1/net/tcp", "header\n" + listen(22) + listen(80) + listen(443))
    assert _parts(watch, tmp_path)["ports"] == {"ok": False, "why": "too many items"}


def test_the_service_runs_the_watch_only_by_name() -> None:
    text = (AUDIT / "control.py").read_text(encoding="utf-8")
    assert '"watch": lambda: watch.collect(HOST, PROC)' in text
    assert 'TOOLS = ("lynis", "aide")' in text  # a call without tools never runs it


def test_the_watch_runs_no_command_and_writes_nothing() -> None:
    text = (AUDIT / "watch.py").read_text(encoding="utf-8")
    for banned in ("subprocess", "os.system", "docker.sock", "write_text", "write_bytes", '"w"'):
        assert banned not in text
    dockerfile = (AUDIT.parent / "docker" / "host-audit.Dockerfile").read_text(encoding="utf-8")
    assert "infra/host-audit/watch.py" in dockerfile
