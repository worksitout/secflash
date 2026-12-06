"""Tests for install.sh's settings step: run with --settings-only in a temporary folder, it writes
.env and stops before Docker. Covers the local mode (your own computer, secflash.localhost, this
computer only), the server mode, and that neither ever switches the dev-only local switch on.

Uses: install.sh, docker-compose.yml (read as text), bash. Used by: pytest. No Docker, no database.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")


def _bash() -> str | None:
    # On Windows plain "bash" can be the WSL launcher; Git's bash runs the script in place.
    if sys.platform == "win32" and GIT_BASH.exists():
        return str(GIT_BASH)
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="bash is not installed")


def run(folder: Path, *args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    """Run a copy of install.sh in `folder` (it works in its own folder), LF line endings."""
    script = (ROOT / "install.sh").read_bytes().replace(b"\r\n", b"\n")
    (folder / "install.sh").write_bytes(script)
    assert BASH is not None
    # Bytes in, so Windows doesn't turn the typed line's \n into \r\n.
    done = subprocess.run(  # noqa: S603  # our own script, fixed arguments
        [BASH, "install.sh", *args],
        cwd=folder,
        input=stdin.encode(),
        capture_output=True,
        timeout=60,
    )
    return subprocess.CompletedProcess(
        done.args, done.returncode, done.stdout.decode(), done.stderr.decode()
    )


def settings(folder: Path) -> dict[str, str]:
    lines = (folder / ".env").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_local_mode_writes_the_settings_for_this_computer(tmp_path: Path) -> None:
    done = run(tmp_path, "--local", "--settings-only")
    assert done.returncode == 0, done.stderr
    env = settings(tmp_path)
    assert env["SECFLASH_DOMAIN"] == "secflash.localhost"
    assert env["SITE_ADDRESS"] == "secflash.localhost"  # Caddy makes the certificate: HTTPS
    assert env["TRUSTED_PROXIES"] == "127.0.0.1/32"
    # The dashboard listens on this computer only, on the usual ports or the spare pair.
    assert (env["HTTP_BIND"], env["HTTPS_BIND"], env["SECFLASH_BASE_URL"]) in {
        ("127.0.0.1:80", "127.0.0.1:443", "https://secflash.localhost"),
        ("127.0.0.1:8088", "127.0.0.1:8443", "https://secflash.localhost:8443"),
    }
    assert "nothing was started" in done.stdout


def test_local_mode_has_every_setting_and_random_secrets(tmp_path: Path) -> None:
    assert run(tmp_path, "--local", "--settings-only").returncode == 0
    env = settings(tmp_path)
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    required = set(re.findall(r"\$\{([A-Z_]+):\?", compose))
    assert len(required) > 3 and required <= set(env)
    secrets = [
        env[k]
        for k in (
            "POSTGRES_PASSWORD",
            "GATUS_WEBHOOK_TOKEN",
            "ZAP_CONTROL_TOKEN",
            "HOST_AUDIT_TOKEN",
            "DIUN_WEBHOOK_TOKEN",
        )
    ]
    assert all(len(s) == 40 for s in secrets) and len(set(secrets)) == 5
    assert len(env["SECFLASH_SECRET_KEY"]) == 44  # a Fernet key


def test_no_mode_sets_the_dev_only_local_switch(tmp_path: Path) -> None:
    local, server = tmp_path / "local", tmp_path / "server"
    local.mkdir()
    server.mkdir()
    assert run(local, "--local", "--settings-only").returncode == 0
    assert run(server, "--server", "--settings-only", stdin="\n").returncode == 0
    for folder in (local, server):
        text = (folder / ".env").read_text(encoding="utf-8")
        assert "SECFLASH_DEV_ALLOW_LOCAL" not in text
        assert "COOKIE_SECURE" not in text  # the compose file keeps it on


def test_an_env_with_the_dev_only_switch_is_refused(tmp_path: Path) -> None:
    assert run(tmp_path, "--local", "--settings-only").returncode == 0
    with (tmp_path / ".env").open("a", encoding="utf-8") as f:
        f.write("SECFLASH_DEV_ALLOW_LOCAL=1\n")
    done = run(tmp_path, "--local", "--settings-only")
    assert done.returncode == 1
    assert "SECFLASH_DEV_ALLOW_LOCAL" in done.stderr


def test_server_mode_still_asks_for_the_domain(tmp_path: Path) -> None:
    done = run(tmp_path, "--server", "--settings-only", stdin="scan.example.com\n")
    assert done.returncode == 0, done.stderr
    env = settings(tmp_path)
    assert env["SECFLASH_DOMAIN"] == "scan.example.com"
    assert env["SECFLASH_BASE_URL"] == "https://scan.example.com"


def test_server_mode_without_a_domain_is_the_tunnel_install(tmp_path: Path) -> None:
    done = run(tmp_path, "--server", "--settings-only", stdin="\n")
    assert done.returncode == 0, done.stderr
    env = settings(tmp_path)
    assert env["SECFLASH_DOMAIN"] == ""
    assert env["SITE_ADDRESS"] == ":80"
    assert env["HTTP_BIND"] == "127.0.0.1:3007"


def test_a_second_run_keeps_the_env_and_its_mode(tmp_path: Path) -> None:
    assert run(tmp_path, "--local", "--settings-only").returncode == 0
    before = (tmp_path / ".env").read_text(encoding="utf-8")
    done = run(tmp_path, "--server", "--settings-only")
    assert done.returncode == 0, done.stderr
    assert "already holds a local install" in done.stdout
    assert (tmp_path / ".env").read_text(encoding="utf-8") == before


def test_an_unknown_option_stops_the_script(tmp_path: Path) -> None:
    done = run(tmp_path, "--locl", "--settings-only")
    assert done.returncode == 1
    assert not (tmp_path / ".env").exists()
