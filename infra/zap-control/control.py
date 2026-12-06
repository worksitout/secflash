"""zap-control: the only service that holds the Docker socket. It runs the ZAP container for one
Automation Framework plan and removes it, so the worker never touches the socket. It can only run the fixed ZAP image, as the container name "secflash-zap", mounting only the
shared work volume. The worker calls POST /run with a bearer token, and POST /stop (same token)
when the scan is cancelled: it kills that one fixed container and nothing else (it takes no
container name or id), so the waiting /run returns and removes it.

Env: ZAP_CONTROL_TOKEN (shared secret), ZAP_IMAGE (pinned by digest), ZAP_NETWORK,
ZAP_WORK_VOLUME, ZAP_XMX (Java heap, 1g), ZAP_MEM_LIMIT (the container's memory cap; empty: the
heap plus 1 GB for the JVM's non-heap memory, so 2g). Uses: the Docker SDK. Used by:
worker.jobs.zapcontrol (over HTTP).
"""

import contextlib
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import docker
from docker.errors import APIError, ImageNotFound, NotFound

TOKEN = os.environ.get("ZAP_CONTROL_TOKEN", "")
IMAGE = os.environ.get(
    "ZAP_IMAGE",
    "zaproxy/zap-stable:2.16.1@sha256:7840969c7c9fead565bf9734b12f49f6886db90b1d35b1f74d79710bbd081dab",
)
NETWORK = os.environ.get("ZAP_NETWORK", "")
WORK_VOLUME = os.environ.get("ZAP_WORK_VOLUME", "")
XMX = os.environ.get("ZAP_XMX", "1g")
# The heap is only part of a JVM's memory (metaspace, threads, code cache, buffers come on top).
# A cap close to the heap gets ZAP killed by the kernel (exit 137) mid-scan, so leave 1 GB more.
HEADROOM_MB = 1024
CONTAINER = "secflash-zap"
MAX_TIMEOUT = 2400  # 40 minutes, hard ceiling
UNITS = {"k": 1 / 1024, "m": 1, "g": 1024}
# ZAP's own calls home are off: -silent "ensures ZAP does not make any unsolicited requests,
# including check for updates" (its check-for-updates and add-on update calls to
# cfu.zaproxy.org), -notel "turns off telemetry calls". Both are listed by `zap.sh -cmd -help`
# in zap-stable 2.16.1; https://www.zaproxy.org/docs/desktop/cmdline/. The image is pinned, so
# nothing would be installed anyway, and the worker's guard proxy blocked every such call.
COMMAND = ["zap.sh", "-cmd", "-silent", "-notel", "-autorun"]


def size_mb(size: str) -> int:
    """A Java/Docker size ("1g", "1536m", "524288k") in MB. A bare number is bytes."""
    s = size.strip().lower().removesuffix("b")
    if s and s[-1] in UNITS:
        return int(float(s[:-1]) * UNITS[s[-1]])
    return int(s) // (1024 * 1024)


def mem_limit_mb() -> int:
    custom = os.environ.get("ZAP_MEM_LIMIT", "").strip()
    return size_mb(custom) if custom else size_mb(XMX) + HEADROOM_MB


def _run_plan(plan: str, timeout: int) -> dict[str, object]:
    client = docker.from_env()
    # Remove a stale container from a previous run that didn't clean up.
    with contextlib.suppress(NotFound):
        client.containers.get(CONTAINER).remove(force=True)
    timeout = max(30, min(int(timeout), MAX_TIMEOUT))
    limit = mem_limit_mb()
    container = client.containers.run(
        IMAGE,
        command=[*COMMAND, plan],
        name=CONTAINER,
        network=NETWORK or None,
        volumes={WORK_VOLUME: {"bind": "/zap/wrk", "mode": "rw"}} if WORK_VOLUME else None,
        environment={"JAVA_OPTS": f"-Xmx{XMX}"},
        mem_limit=f"{limit}m",
        detach=True,
    )
    oom = False
    try:
        result = container.wait(timeout=timeout)
        code = int(result.get("StatusCode", -1))
        log = container.logs(tail=60).decode("utf-8", "replace")
        # Read before the container is removed: afterwards nobody can tell a kill for memory
        # from any other exit 137.
        with contextlib.suppress(NotFound, APIError):
            container.reload()
            oom = bool((container.attrs.get("State") or {}).get("OOMKilled"))
    except Exception:  # timeout or connection: kill it  # noqa: BLE001
        with contextlib.suppress(APIError):
            container.kill()
        code, log = -1, "zap timed out"
    finally:
        with contextlib.suppress(NotFound, APIError):
            container.remove(force=True)
    return {"exit": code, "log": log[-2000:], "oom_killed": oom, "mem_limit_mb": limit}


def _runs_zap_image(container: Any) -> bool:
    """True when the container runs the fixed ZAP image. IMAGE is pinned as "repo:tag@sha256:...";
    an image pulled by digest may carry no tag, so its repo digest counts too."""
    image = container.image
    if IMAGE in (getattr(image, "tags", None) or []):
        return True
    if "@" not in IMAGE:
        return False
    repo, digest = IMAGE.split("@", 1)
    repo = repo.rsplit(":", 1)[0] if ":" in repo.rsplit("/", 1)[-1] else repo
    repo_digests = ((getattr(image, "attrs", None) or {}).get("RepoDigests")) or []
    return any(d.endswith("@" + digest) and d.split("@", 1)[0].endswith(repo) for d in repo_digests)


def _stop() -> dict[str, object]:
    """Kill the running ZAP container, if there is one. Only ever the fixed name, and only when it
    runs the fixed image: nothing in the request can point it at another container."""
    client = docker.from_env()
    try:
        container = client.containers.get(CONTAINER)
    except NotFound:
        return {"stopped": False}
    if not _runs_zap_image(container):
        return {"stopped": False, "error": "not the ZAP image"}
    with contextlib.suppress(APIError):
        container.kill()
    return {"stopped": True}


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
        if self.path not in ("/run", "/stop"):
            self._send(404, {"error": "not found"})
            return
        auth = self.headers.get("Authorization", "")
        if not TOKEN or not secrets.compare_digest(auth, f"Bearer {TOKEN}"):
            self._send(401, {"error": "bad token"})
            return
        if self.path == "/stop":
            try:
                self._send(200, _stop())
            except APIError as exc:
                self._send(500, {"error": f"docker: {exc}"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            plan = str(body["plan"])
        except (ValueError, KeyError):
            self._send(400, {"error": "need a plan path"})
            return
        if not plan.startswith("/zap/wrk/"):
            self._send(400, {"error": "plan must be in /zap/wrk"})
            return
        try:
            self._send(200, _run_plan(plan, int(body.get("timeout", 600))))
        except (ImageNotFound, APIError) as exc:
            self._send(500, {"error": f"docker: {exc}"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()  # noqa: S104
