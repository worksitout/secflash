"""host-audit: runs the inside-the-box audits of the server SecFlash runs on, and nothing else.
The worker calls POST /run with a bearer token; this service runs a fixed list of read-only tools
and returns their raw reports, which the worker parses (worker/jobs/server/inside.py).

The host's root is mounted read-only at /host, with a private tmpfs at /host/tmp for scratch
files (nothing is written to the host's disk) and another hiding /host/run (the host's Docker,
containerd and systemd sockets), and the service sees host processes (pid: host).
It has no Docker socket. Tools run as separate programs; their code is never copied into SecFlash:
- Lynis (GPL-3.0) is shell scripts. They are copied into the tmpfs and run with chroot /host, so
  Lynis reads the host's real config and runs the host's own sshd, dpkg and sysctl;
- AIDE (GPL-2.0) runs here against /host paths, with its database in this service's volume.
  The first run records a baseline; each later run reports what changed since the last one.
- posture (posture.py) reads a fixed list of host files and process names for the Server page's
  Verify buttons (unattended-upgrades, sshd password login, WireGuard and its alternatives,
  CrowdSec, fail2ban, Diun, backups).
  It runs no command and is only run when asked for by name.
- health, inventory and packages (inventory.py) read machine health, listening ports, the kernel,
  containers (from Docker's files, never their environment), accounts and the package list, with
  no command either, also only when asked for by name.
- watch (watch.py) reads what an intruder uses to stay on a box (account files, SSH keys,
  sudoers, cron, systemd units, PAM, ld.so.preload, listening ports) as names, hashes and
  fingerprints, for the worker to compare with its last look. No command, only when named.
- events (events.py) reads what happened since the last look: new sshd lines of auth.log and new
  records of wtmp and btmp (as counts and addresses, never a line or a user name), CPU used per
  process, bytes sent and open outbound connections from /proc. It keeps nothing here: the
  caller sends back the "memory" of the last answer. No command, only when named.
- updates (updates.py) reads what the updates and backup watch needs: the automatic-update
  settings, the packages apt's security lists hold a newer version of, apt's own stamps of its
  last good run, the kernel in /boot and the backup stamp. No command, only when named.
- files (files.py), for the malware watch: POST /files/list lists the folders an admin named
  (counts, and each file's size and times), POST /files/pack sends a batch of those files to the
  worker as a tar stream, where YARA-X checks them. No link is followed, only regular files are
  read, and there are caps on file size, file count and time. No command.
Env: HOST_AUDIT_TOKEN (shared secret). Used by: docker-compose.yml (host-audit service).
"""

import json
import os
import secrets
import shutil
import subprocess  # noqa: S404 (fixed commands, no shell input from callers)
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import events  # noqa: E402 (lives next to this file, in /app in the image)
import files  # noqa: E402
import inventory  # noqa: E402
import posture  # noqa: E402
import updates  # noqa: E402
import watch  # noqa: E402

TOKEN = os.environ.get("HOST_AUDIT_TOKEN", "")
HOST = Path(os.environ.get("HOST_ROOT", "/host"))
SCRATCH = "/tmp/secflash-audit"  # noqa: S108 (inside the chroot: a private tmpfs, not shared /tmp)
LYNIS_SHARE = Path("/usr/share/lynis")
AIDE_CONF = "/etc/secflash/aide.conf"
AIDE_DB = Path("/var/lib/aide/aide.db")
TIMEOUT = 600  # per tool; two tools stay inside the queue's 30 min stale limit
MAX_OUT = 400_000
TOOLS = ("lynis", "aide")  # what a call without "tools" runs; the rest only run when named
PROC = Path(os.environ.get("PROC_ROOT", "/proc"))  # host processes (pid: host)
MAX_BODY = 4_000_000  # a pack request names up to 1,000 paths


def _run(args: list[str], timeout: int = TIMEOUT) -> tuple[int, str]:
    try:
        r = subprocess.run(  # noqa: S603 (fixed arguments)
            args, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
    except subprocess.TimeoutExpired:
        return -1, "timed out"
    except OSError as exc:
        return -1, f"could not start: {exc}"
    return r.returncode, (r.stdout + r.stderr)[-MAX_OUT:]


def run_lynis() -> dict[str, object]:
    """Stage Lynis in the scratch tmpfs (its own layout: ./lynis, ./include, ./plugins, ./db)
    and run it inside the host root."""
    inside = f"{SCRATCH}/lynis"
    dest = HOST / inside.lstrip("/")
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(LYNIS_SHARE, dest)
    shutil.copy("/usr/sbin/lynis", dest / "lynis")
    shutil.copy("/etc/lynis/default.prf", dest / "default.prf")
    if Path("/etc/lynis/plugins").is_dir():  # Debian keeps the plugins under /etc
        shutil.copytree("/etc/lynis/plugins", dest / "plugins", dirs_exist_ok=True)
    report = f"{inside}/report.dat"
    code, out = _run(
        [
            "chroot", str(HOST), "/bin/sh", "-c",
            f"cd {inside} && sh ./lynis audit system --quick --no-colors --no-log "
            f"--report-file {report} --profile {inside}/default.prf --plugindir {inside}/plugins",
        ]
    )  # fmt: skip
    path = HOST / report.lstrip("/")
    text = path.read_text(errors="replace")[:MAX_OUT] if path.exists() else ""
    shutil.rmtree(dest, ignore_errors=True)
    return {"exit": code, "report": text, "log": out[-4000:]}


def run_aide() -> dict[str, object]:
    conf = f"--config={AIDE_CONF}"
    new = AIDE_DB.with_name("aide.db.new")
    baseline = not AIDE_DB.exists()
    code, out = _run(["aide", conf, "--init" if baseline else "--update"])
    if new.exists():
        new.replace(AIDE_DB)  # the next audit reports changes since this one
    return {"exit": code, "baseline": baseline, "log": out}


def run_posture() -> dict[str, object]:
    return posture.collect(HOST, PROC)


RUNNERS = {
    "lynis": run_lynis,
    "aide": run_aide,
    "posture": run_posture,
    "health": lambda: inventory.health(HOST, PROC),
    "inventory": lambda: inventory.collect(HOST, PROC),
    "packages": lambda: inventory.package_files(HOST),
    "watch": lambda: watch.collect(HOST, PROC),
    "updates": lambda: updates.collect(HOST, PROC),
}
# Runners that read on from where the last call stopped: they get the request's "memory".
RESUMING = {"events": lambda memory: events.collect(HOST, PROC, memory)}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a: object) -> None:
        return

    def _send(self, code: int, body: dict[str, object]) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path not in ("/run", "/files/list", "/files/pack"):
            self._send(404, {"error": "not found"})
            return
        auth = self.headers.get("Authorization", "")
        if not TOKEN or not secrets.compare_digest(auth, f"Bearer {TOKEN}"):
            self._send(401, {"error": "bad token"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if self.path != "/run":
            self._files(length)
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            tools = [t for t in body.get("tools", TOOLS) if t in RUNNERS or t in RESUMING]
            memory = body.get("memory")
        except (ValueError, AttributeError, TypeError):
            self._send(400, {"error": "bad request"})
            return
        out: dict[str, object] = {}
        for tool in tools:
            try:
                if tool in RESUMING:
                    out[tool] = RESUMING[tool](memory if isinstance(memory, dict) else {})
                else:
                    out[tool] = RUNNERS[tool]()
            except Exception as exc:  # noqa: BLE001 (one tool failing must not hide the other)
                out[tool] = {"exit": -1, "error": f"{type(exc).__name__}: {exc}"}
        self._send(200, out)

    def _files(self, length: int) -> None:
        """The malware watch's two calls (files.py). A pack is a tar stream: no length up front,
        so the connection closes when it ends (HTTP/1.0, this server's default)."""
        try:
            body = json.loads(self.rfile.read(min(length, MAX_BODY)) or b"{}")
            if not isinstance(body, dict):
                raise TypeError("not an object")
        except (ValueError, TypeError):
            self._send(400, {"error": "bad request"})
            return
        if self.path == "/files/list":
            self._send(200, files.list_folders(HOST, body))
            return
        try:
            root_fd, paths, max_size = files.open_pack(HOST, body)
        except (files.FolderRefused, ValueError, TypeError) as exc:
            self._send(400, {"error": str(exc)[:300]})
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/x-tar")
        self.end_headers()
        try:
            files.write_pack(root_fd, paths, max_size, self.wfile)
        except (BrokenPipeError, ConnectionResetError):
            return  # the worker stopped reading (its time cap): nothing to tidy up


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()  # noqa: S104
