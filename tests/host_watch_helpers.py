"""Shared helpers for the host watch tests: a fake host root with accounts, an SSH key, sudo rules,
cron, systemd, PAM and listening ports, and host-audit's watch module loaded from infra/host-audit
the way its container runs it.

Uses: infra/host-audit (watch.py and what it imports). Used by: tests/test_host_watch*.py,
tests/test_detections_api.py.
"""

import base64
import hashlib
import importlib.util
import sys
from pathlib import Path
from typing import Any

AUDIT = Path(__file__).parent.parent / "infra" / "host-audit"
HASH = "$6$salt$THIS_HASH_MUST_NEVER_LEAVE"
COMMENT = "alice@private.example"
CRON_SECRET = "TOKEN=THIS_SECRET_MUST_NEVER_LEAVE"  # noqa: S105 (a fake value the tests look for)
TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue\n"


def load_watch() -> Any:
    """infra/host-audit/watch.py as a module, with its folder on the path for its own imports."""
    if str(AUDIT) not in sys.path:
        sys.path.insert(0, str(AUDIT))
    spec = importlib.util.spec_from_file_location("watch", AUDIT / "watch.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["watch"] = mod
    spec.loader.exec_module(mod)
    return mod


def write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def key(seed: bytes = b"first-key") -> tuple[str, str]:
    """(base64 key body, its SHA256 fingerprint)."""
    raw = hashlib.sha256(seed).digest()
    fingerprint = base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    return base64.b64encode(raw).decode(), f"SHA256:{fingerprint}"


def authorized(*seeds: bytes) -> str:
    return "".join(f"ssh-ed25519 {key(seed)[0]} {COMMENT}\n" for seed in seeds)


def listen(port: int, address: str = "00000000") -> str:
    """One LISTEN line of /proc/net/tcp (the address is little-endian hex)."""
    return f"   0: {address}:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000\n"


def fake_box(tmp_path: Path) -> tuple[Path, Path]:
    """(host root, proc root) of a small box: root and alice, one key, ports 22 and 443."""
    host, proc = tmp_path / "host", tmp_path / "proc"
    write(
        host,
        "etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\n"
        "www-data:x:33:33::/var/www:/usr/sbin/nologin\n"
        "alice:x:1000:1000::/home/alice:/bin/bash\n",
    )
    write(host, "etc/shadow", f"root:!:1::::::\nwww-data:*:1::::::\nalice:{HASH}:1::::::\n")
    write(host, "etc/group", "root:x:0:\nsudo:x:27:alice\ndocker:x:999:\n")
    write(host, "home/alice/.ssh/authorized_keys", authorized(b"first-key"))
    write(host, "etc/sudoers", "root ALL=(ALL:ALL) ALL\n")
    write(host, "etc/sudoers.d/90-cloud", "alice ALL=(ALL) NOPASSWD:ALL\n")
    write(host, "etc/pam.d/sshd", "auth required pam_unix.so\n")
    write(host, "etc/crontab", "17 * * * * root run-parts /etc/cron.hourly\n")
    write(host, "var/spool/cron/crontabs/alice", f"{CRON_SECRET}\n0 3 * * * /home/alice/backup\n")
    write(host, "etc/systemd/system/app.service", "[Service]\nExecStart=/usr/bin/app\n")
    write(host, "usr/lib/systemd/system/ssh.service", "[Service]\nExecStart=/usr/sbin/sshd\n")
    write(proc, "1/net/tcp", TCP_HEADER + listen(22) + listen(443) + listen(5432, "0100007F"))
    return host, proc
