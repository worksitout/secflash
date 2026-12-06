"""Guarded forward proxy for Chromium: every connection the browser makes, each redirect
hop included, is checked by the SSRF guard and goes to the address that was checked.

Chromium gets this as its proxy (loopback included), so it never resolves DNS or connects
on its own. CONNECT tunnels go to the checked address; plain http requests are sent with
core.targets.guarded_client without following redirects, so Chromium asks again per hop.
Uses: core.targets, httpx. Used by: worker.jobs.page_visit.
"""

import contextlib
import select
import socket
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.targets import TargetBlocked, check_url, guarded_client, resolve_checked

HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}
IDLE_SECONDS = 30
MAX_RESPONSE_BYTES = 20_000_000


def _connect(addrs: list[str], port: int) -> socket.socket:
    last: OSError | None = None
    for addr in addrs:
        try:
            return socket.create_connection((addr, port), timeout=15)
        except OSError as exc:
            last = exc
    raise last or OSError("no address")


def _pipe(a: socket.socket, b: socket.socket) -> None:
    socks = [a, b]
    while True:
        ready, _, _ = select.select(socks, [], [], IDLE_SECONDS)
        if not ready:
            return
        for s in ready:
            data = s.recv(65536)
            if not data:
                return
            (b if s is a else a).sendall(data)


def _handler(allows: Callable[[str], bool], allowed_ports: list[int]) -> type:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # one request per connection, closed after

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_CONNECT(self) -> None:
            host, _, port_text = self.path.rpartition(":")
            host = host.strip("[]")
            try:
                port = int(port_text)
            except ValueError:
                self.send_error(400)
                return
            shown = f"[{host}]" if ":" in host else host
            if not allows(f"https://{shown}:{port}/"):
                self.send_error(403)
                return
            try:
                upstream = _connect(resolve_checked(host, port), port)
            except (TargetBlocked, OSError):
                self.send_error(502)
                return
            with upstream:
                self.send_response(200, "Connection established")
                self.end_headers()
                with contextlib.suppress(OSError):
                    _pipe(self.connection, upstream)

        def _forward(self) -> None:
            url = self.path
            if not url.startswith("http://") or not allows(url):
                self.send_error(403)
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else None
            headers = [(k, v) for k, v in self.headers.items() if k.lower() not in HOP_HEADERS]
            started = False
            try:
                with (
                    guarded_client(allowed_ports, follow_redirects=False, timeout=20) as client,
                    client.stream(self.command, url, headers=headers, content=body) as resp,
                ):
                    self.send_response(resp.status_code, resp.reason_phrase)
                    for k, v in resp.headers.multi_items():
                        if k.lower() not in HOP_HEADERS:
                            self.send_header(k, v)
                    self.end_headers()
                    started = True
                    sent = 0
                    for chunk in resp.iter_raw():
                        sent += len(chunk)
                        if sent > MAX_RESPONSE_BYTES:
                            break
                        self.wfile.write(chunk)
            except (TargetBlocked, httpx.HTTPError, OSError):
                if not started:
                    with contextlib.suppress(OSError):
                        self.send_error(502)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _forward

    return Handler


class HostGuard:
    """Resolve and check each host once; `allows(url)` says whether a request to it is allowed.
    Used as the guard for the GuardProxy, and by Playwright, ZAP and Locust. Records blocked URLs
    and the first checked address per host (for the data flow map)."""

    def __init__(self, allowed_ports: list[int], only_hosts: set[str] | None = None) -> None:
        self.allowed_ports = allowed_ports
        # When set, nothing but these hosts is reached (ZAP: its attacks never leave the app).
        self.only_hosts = {h.lower() for h in only_hosts} if only_hosts is not None else None
        self.ok_hosts: dict[tuple[str, int], bool] = {}
        self.blocked: list[str] = []
        self.ips: dict[str, str] = {}

    def allows(self, url: str) -> bool:
        parts = urlsplit(url)
        if parts.scheme in ("data", "blob", "about"):
            return True
        try:
            check_url(url, self.allowed_ports if parts.scheme in ("http", "https") else [])
            if self.only_hosts is not None and (parts.hostname or "") not in self.only_hosts:
                raise TargetBlocked(f"{parts.hostname} is outside this scan's hosts")
            port = parts.port or (443 if parts.scheme == "https" else 80)
            key = (parts.hostname or "", port)
            if key not in self.ok_hosts:
                try:
                    addrs = resolve_checked(key[0], port)
                    self.ips.setdefault(key[0], addrs[0])
                    self.ok_hosts[key] = True
                except TargetBlocked:
                    self.ok_hosts[key] = False
            if not self.ok_hosts[key]:
                raise TargetBlocked(f"{key[0]} resolves to a blocked address")
        except TargetBlocked:
            self.blocked.append(url[:300])
            return False
        return True

    def blocked_counts(self, limit: int = 20) -> list[dict[str, object]]:
        """Each blocked URL once with how often it was tried, most tried first, at most `limit`.
        A tool retrying one URL shows as one line, not twenty."""
        counts: dict[str, int] = {}
        for url in self.blocked:
            counts[url] = counts.get(url, 0) + 1
        ranked = sorted(counts.items(), key=lambda kv: -kv[1])
        return [{"url": url, "count": n} for url, n in ranked[:limit]]


class GuardProxy:
    """Runs the guarded forward proxy in a background thread for one job. Default binds 127.0.0.1
    (Chromium, Locust in the same container). Bind "0.0.0.0" so another container (ZAP) can reach
    it at worker:<port>."""

    def __init__(
        self, allows: Callable[[str], bool], allowed_ports: list[int], host: str = "127.0.0.1"
    ) -> None:
        self.httpd = ThreadingHTTPServer((host, 0), _handler(allows, allowed_ports))
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def server(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> "GuardProxy":
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
