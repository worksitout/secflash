"""Fake test site with known problems: missing headers, weak cookies, an exposed .env,
a leaked key in JS, an outdated jQuery, a third-party script, and RE exposure (a public source
map, open GraphQL introspection, public API docs, a debug page, stack traces, an API that sends
an email and role, no rate limit), a CORS setup that echoes any origin with credentials, admin
panels (phpMyAdmin, a WordPress login, the Tomcat manager) and a weak MTA-STS policy file. "good"
mode fixes them. It can also pose as a hosting vendor
(tests.site.vendors) whose firewall starts blocking after a number of requests, or answers every
page with its challenge from the moment a test sets changes["challenge"]. /echo-headers
answers with the request headers it got and /away?to= redirects anywhere, for header tests.
A test can put small text files on a running site (FakeSite.files, path to body). The visitor
data map's pages live under /dm/ (tests.site.data_map), and the
signed-in part with its two users under /acct/ (tests.site.accounts; FakeSite.portal).
FakeSite.changes lets a test change the running site between two looks (the drift check): home
page headers, extra scripts, a file's content, an error status, another home page, or HTML pages
at paths of the test's choosing.

Uses: the standard library only. Used by: tests (fixture), `python -m tests.site.server`.
Never point a real scan at anything but this from tests.
"""

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from tests.site import data_map
from tests.site.accounts import Portal
from tests.site.dom import DOM_BAD, DOM_GOOD
from tests.site.vendors import VENDORS

PUBLIC = Path(__file__).parent / "public"

GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "X-Frame-Options": "DENY",
}

# RE exposure (bad mode only): what a reverse engineer would find.
RE_JSON = {
    "/api/me": {"id": 7, "name": "Jane", "email": "jane.doe@example.com", "role": "admin"},
    "/openapi.json": {
        "openapi": "3.0.0",
        "info": {"title": "Fake shop", "version": "1"},
        "paths": {"/api/me": {"get": {}}, "/api/orders": {"get": {}, "post": {}}},
    },
    "/actuator/env": {"activeProfiles": ["prod"], "propertySources": []},
}
GRAPHQL_SCHEMA = {
    "data": {
        "__schema": {
            "types": [{"name": "Query"}, {"name": "Order"}, {"name": "__Type"}],
            "mutationType": {"fields": [{"name": "deleteOrder"}, {"name": "refundOrder"}]},
        }
    }
}
STACK_TRACE = (
    b"Internal Server Error\nTraceback (most recent call last):\n"
    b"  File \"/srv/fakeshop/app.py\", line 42, in handle\nKeyError: 'page'\n"
)

SECRET_FILES = {
    "/.env": ("text/plain", b"DB_PASSWORD=hunter2-fake-test-value\nAPP_KEY=fake\n"),
    "/.git/HEAD": ("text/plain", b"ref: refs/heads/main\n"),
    "/.git/config": ("text/plain", b"[core]\n\trepositoryformatversion = 0\n"),
}
# Admin panels the bad site answers with (path -> status, extra headers, body). Only their
# fingerprints matter: no form here does anything.
ADMIN_PANELS: dict[str, tuple[int, dict[str, str], bytes]] = {
    "/phpmyadmin/": (
        200,
        {},
        b'<html><head><title>phpMyAdmin</title></head><body><form method="post">'
        b'<input name="pma_username"></form></body></html>',
    ),
    "/wp-login.php": (
        200,
        {},
        b"<html><head><title>Log In &lsaquo; Fake shop &#8212; WordPress</title></head><body>"
        b'<form name="loginform" id="loginform" action="/wp-login.php" method="post">'
        b"</form></body></html>",
    ),
    "/manager/html": (
        401,
        {"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'},
        b"<html><body>401 Unauthorized</body></html>",
    ),
    # Two AI tools answering with no login: Ollama's model list and Qdrant's collections.
    "/api/tags": (
        200,
        {},
        b'{"models":[{"name":"llama3:latest","model":"llama3:latest",'
        b'"modified_at":"2026-01-01T00:00:00Z","size":1,"digest":"abc","details":{}}]}',
    ),
    "/collections": (
        200,
        {},
        b'{"usage":{"hardware":{}},"time":0.002,"status":"ok",'
        b'"result":{"collections":[{"name":"docs"}]}}',
    ),
}
# The MTA-STS policy file (served at /.well-known/mta-sts.txt): testing mode and an MX the domain
# doesn't use on the bad site, enforce and a matching pattern on the good one.
MTA_STS = {
    "bad": b"version: STSv1\nmode: testing\nmx: mx.other.example\nmax_age: 86400\n",
    "good": b"version: STSv1\nmode: enforce\nmx: *.fakeshop.test\nmax_age: 604800\n",
}

# A fake Supabase project the frontend names (bad mode): its anon and service_role keys, a
# PostgREST OpenAPI root listing tables, per-table count-only reads (Row Level Security off on
# some), and a storage bucket list. The service_role key in the browser is a critical leak on its
# own; the anon key lets anyone read the tables that answer. Values are fake.
SUPABASE_ANON = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiIsInJlZiI6ImZha2Vwcm9qIiwi"
    "aXNzIjoic3VwYWJhc2UiLCJpYXQiOjE3MDAwMDAwMDB9.ZmFrZXNpZ25hdHVyZQ"
)
SUPABASE_SERVICE_ROLE = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIiwicmVmIjoiZmFrZXByb2oi"
    "LCJpc3MiOiJzdXBhYmFzZSIsImlhdCI6MTcwMDAwMDAwMH0.ZmFrZXNpZ25hdHVyZQ"
)
SUPABASE_OPENAPI = {
    "swagger": "2.0",
    "info": {"title": "standard public schema", "version": "12.0"},
    "definitions": {"profiles": {}, "orders": {}, "public_posts": {}, "secrets": {}},
    "paths": {"/profiles": {}, "/orders": {}, "/public_posts": {}, "/secrets": {}},
}
# table -> (readable, total rows). "secrets" has RLS on and refuses the anon read.
SUPABASE_TABLES = {
    "profiles": (True, 42),
    "orders": (True, 5),
    "public_posts": (True, 120),
    "secrets": (False, 0),
}
SUPABASE_BUCKETS = [
    {"id": "avatars", "name": "avatars", "public": True},
    {"id": "user-uploads", "name": "user-uploads", "public": False},
]
# What the bad frontend ships: the Supabase client config (URL plus both keys), so re_probe can
# find and probe them. SUPABASE_ORIGIN is the fake site's own origin. No external bucket URL is
# put here on purpose: it would make the SSRF guard resolve and reach a real host during tests.
SUPABASE_SCRIPT = (
    "<script>window.SUPABASE_URL='SUPABASE_ORIGIN';"
    f"window.SUPABASE_ANON_KEY='{SUPABASE_ANON}';"
    f"window.SUPABASE_SERVICE_ROLE_KEY='{SUPABASE_SERVICE_ROLE}';</script>"
)

# S3-style and Firebase-style listing bodies the fake site serves so the object-store lister can
# be tested offline (the lister is pointed at the fake site's own origin, not a real cloud host).
S3_LIST_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    b"<Name>fake-bucket</Name><KeyCount>3</KeyCount>"
    b"<Contents><Key>a.txt</Key></Contents></ListBucketResult>"
)
FIREBASE_LIST_JSON = b'{"items":[{"name":"a.jpg"},{"name":"b.jpg"}]}'


def make_handler(
    mode: str,
    third_party_origin: str = "",
    vendor: str = "",
    block_after: int | None = None,
    files: dict[str, bytes] | None = None,
    changes: dict[str, Any] | None = None,
    portal: Portal | None = None,
) -> type[BaseHTTPRequestHandler]:
    """changes (read on every request): "headers" set on the home page (None takes one off),
    "scripts" added to its head, "files" (path -> bytes) served in place of a static file, and
    "status", an error the home page answers with, "home_html", the page it answers with in
    place of the site's (with "status", else 200), "pages" (path -> bytes), HTML pages served at
    those paths, "redirects" (path -> address), paths that now send the visitor elsewhere (both
    for the site content watch), and "challenge", a vendor (tests.site.vendors)
    whose firewall answers every request from now on."""
    pose = VENDORS.get(vendor, {})
    extra_files = files if files is not None else {}
    changed: dict[str, Any] = {} if changes is None else changes
    served = [0]
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = str(pose.get("server", "nginx/1.18.0"))

        challenger = ""  # the Server header of the vendor now challenging, if any

        def version_string(self) -> str:
            # A vendor's edge sends its own Server header, without Python's version after it.
            if self.challenger:
                return self.challenger
            return self.server_version if pose else super().version_string()

        def _challenged(self) -> bool:
            """changes["challenge"]: that vendor's firewall answers everything; its own
            challenge scripts are still served, as on the real edge."""
            vendor = VENDORS.get(str(changed.get("challenge") or ""))
            if vendor is None:
                return False
            self.challenger = str(vendor["server"])
            shared: dict[str, str] = vendor["headers"]  # type: ignore[assignment]
            if self.path.startswith(str(vendor["files"])):
                self._send(200, "application/javascript", b"/* challenge */", shared)
                return True
            code, extra, body = vendor["block"]  # type: ignore[misc]
            self._send(code, "text/html", body, {**shared, **extra})
            return True

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _vendor_blocked(self) -> bool:
            """Posing as a vendor: after block_after requests, every answer is its firewall's."""
            if self._challenged():
                return True
            if not pose or block_after is None:
                return False
            with lock:
                served[0] += 1
                if served[0] <= block_after:
                    return False
            code, extra, body = pose["block"]  # type: ignore[misc]
            self._send(code, "text/html", body, extra)
            return True

        def _send(self, code: int, ctype: str, body: bytes, extra: dict[str, str]) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            vendor_headers: dict[str, str] = pose.get("headers", {})  # type: ignore[assignment]
            for k, v in {**vendor_headers, **extra}.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_OPTIONS(self) -> None:
            # A CORS preflight: the bad site allows any origin with credentials on its API.
            path = self.path.split("?", 1)[0]
            origin = self.headers.get("Origin")
            if mode == "bad" and origin and path.startswith("/api/"):
                cors = {
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                    "Access-Control-Allow-Methods": "GET, POST",
                }
                self._send(204, "text/plain", b"", cors)
                return
            self._send(405, "text/plain", b"", {})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            if self._vendor_blocked():
                return
            if portal is not None and portal.handles(path):
                self._send(*portal.post(path, body, self.headers))
                return
            if mode == "bad" and path == "/graphql" and b"__schema" in body:
                self._send(200, "application/json", json.dumps(GRAPHQL_SCHEMA).encode(), {})
                return
            if data_map.third_party(path):
                self._send(200, "text/plain", b"", {"Access-Control-Allow-Origin": "*"})
                return
            self._send(404, "text/plain", b"not found", {})

        def do_GET(self) -> None:
            if self._vendor_blocked():
                return
            path = self.path.split("?", 1)[0]
            if portal is not None and portal.handles(path):
                self._send(*portal.get(self.path, self.headers))
                return
            headers: dict[str, str] = {}
            if mode == "good":
                headers.update(GOOD_HEADERS)
            else:
                headers["X-Powered-By"] = "PHP/7.2.0"
            origin = self.headers.get("Origin")
            if mode == "bad" and origin and path in RE_JSON and path.startswith("/api/"):
                # Echoes any origin (null too) and allows credentials.
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            elif mode == "bad" and origin and path == "/":
                headers["Access-Control-Allow-Origin"] = "*"
                headers["Access-Control-Allow-Credentials"] = "true"
            if mode == "bad" and path in ADMIN_PANELS:
                code, extra, body = ADMIN_PANELS[path]
                self._send(code, "text/html; charset=utf-8", body, {**extra, **headers})
                return
            if path in extra_files:
                self._send(200, "text/plain", extra_files[path], headers)
                return
            if path == "/.well-known/mta-sts.txt" and mode in MTA_STS:
                self._send(200, "text/plain", MTA_STS[mode], headers)
                return
            if path == "/redirect":
                self._send(301, "text/plain", b"", {"Location": "/", **headers})
                return
            if path == "/echo-headers":
                # The request headers it got, so a test can see what a check sent.
                got = {k.lower(): v for k, v in self.headers.items()}
                self._send(200, "application/json", json.dumps(got).encode(), headers)
                return
            if path == "/away":
                # A redirect to wherever ?to= says (test site only), for cross-origin hops.
                target = parse_qs(urlsplit(self.path).query).get("to", ["/"])[0]
                self._send(302, "text/plain", b"", {"Location": target, **headers})
                return
            if path == "/robots.txt":
                host = self.headers.get("Host", "127.0.0.1")
                body = f"Sitemap: http://{host}/sitemap.xml\n".encode()
                self._send(200, "text/plain", body, headers)
                return
            if path == "/sitemap.xml":
                host = self.headers.get("Host", "127.0.0.1")
                locs = "".join(
                    f"<url><loc>http://{host}{p}</loc></url>"
                    for p in ("/", "/shop", "/shop/item", "/admin")
                )
                # An off-host entry that discover must filter out (same-host contract).
                locs += "<url><loc>http://other.example/secret</loc></url>"
                body = f'<?xml version="1.0"?><urlset>{locs}</urlset>'.encode()
                self._send(200, "application/xml", body, headers)
                return
            if path in ("/to-metadata", "/static/to-metadata.js"):
                target = "http://169.254.169.254/latest/meta-data/"
                self._send(302, "text/plain", b"", {"Location": target, **headers})
                return
            if path == "/script-redirect":
                html = b'<html><body><script src="/static/to-metadata.js"></script></body></html>'
                self._send(200, "text/html; charset=utf-8", html, headers)
                return
            if mode == "bad" and path == "/rest/v1/":
                self._send(200, "application/json", json.dumps(SUPABASE_OPENAPI).encode(), headers)
                return
            if mode == "bad" and path.startswith("/rest/v1/"):
                table = path[len("/rest/v1/") :]
                readable, rows = SUPABASE_TABLES.get(table, (False, 0))
                if not readable:
                    self._send(401, "application/json", b'{"message":"permission denied"}', headers)
                    return
                cr = {"Content-Range": f"*/{rows}", **headers}
                self._send(200, "application/json", b"[]", cr)
                return
            if mode == "bad" and path == "/storage/v1/bucket":
                self._send(200, "application/json", json.dumps(SUPABASE_BUCKETS).encode(), headers)
                return
            if path == "/s3-listing":  # object-store lister test (S3 XML)
                self._send(200, "application/xml", S3_LIST_XML, headers)
                return
            if path.startswith("/v0/b/"):  # object-store lister test (Firebase JSON)
                self._send(200, "application/json", FIREBASE_LIST_JSON, headers)
                return
            if mode == "bad" and path in RE_JSON:
                self._send(200, "application/json", json.dumps(RE_JSON[path]).encode(), headers)
                return
            if mode == "bad" and path.startswith("/secflash-"):
                # A missing page answers with a framework stack trace (verbose errors).
                self._send(500, "text/plain", STACK_TRACE, headers)
                return
            if mode == "bad" and path in SECRET_FILES:
                ctype, body = SECRET_FILES[path]
                self._send(200, ctype, body, headers)
                return
            dm = data_map.third_party(path)
            if dm is not None:
                self._send(200, dm[0], dm[1], {"Access-Control-Allow-Origin": "*"})
                return
            dm_page = data_map.page(path, third_party_origin)
            if dm_page is not None:
                self._send(200, "text/html; charset=utf-8", dm_page, headers)
                return
            if path in changed.get("redirects", {}):
                self._send(302, "text/plain", b"", {"Location": changed["redirects"][path]})
                return
            if path == "/" and (changed.get("status") or changed.get("home_html")):
                body = changed.get("home_html") or b"<html>Down</html>"
                self._send(int(changed.get("status") or 200), "text/html", body, headers)
                return
            if path in changed.get("files", {}):
                self._send(200, "application/javascript", changed["files"][path], headers)
                return
            if path in changed.get("pages", {}):
                self._send(200, "text/html; charset=utf-8", changed["pages"][path], headers)
                return
            if path in ("/", "/index.html", "/checkout"):
                html = (PUBLIC / "index.html").read_text()
                tags = "".join(
                    f'<script src="{src}"></script>' for src in changed.get("scripts", [])
                )
                html = html.replace("</head>", f"{tags}</head>")
                for name, value in changed.get("headers", {}).items():
                    headers.pop(name, None)
                    if value is not None:
                        headers[name] = value
                if mode == "good":
                    html = html.replace("<!--BAD-->", "").replace(
                        '<script src="/static/jquery-1.12.4.min.js"></script>', ""
                    )
                    html = html.replace('<script src="/static/app.js"></script>', "")
                    html = html.replace('<script src="/static/obfuscated.js"></script>', "")
                html = html.replace("THIRD_PARTY_ORIGIN", third_party_origin or "")
                if mode == "bad":
                    headers["Set-Cookie"] = "session=abc123; Path=/"
                    origin = f"http://{self.headers.get('Host', '127.0.0.1')}"
                    # A fake login token and an email in browser storage (privacy check), plus the
                    # Supabase client config (URL and keys) a reverse engineer would read.
                    html = html.replace(
                        "</head>",
                        "<script>localStorage.setItem('auth_token', "
                        "'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.ZmFrZXNpZ25hdHVyZQ');"
                        "sessionStorage.setItem('profile', 'jane.doe@example.com');"
                        "localStorage.setItem('theme', 'dark');</script>"
                        + SUPABASE_SCRIPT.replace("SUPABASE_ORIGIN", origin)
                        + "</head>",
                    )
                    html = html.replace("</body>", DOM_BAD + "</body>")
                else:
                    headers["Set-Cookie"] = "session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"
                    html = html.replace("</body>", DOM_GOOD + "</body>")
                self._send(200, "text/html; charset=utf-8", html.encode(), headers)
                return
            static = (PUBLIC / path.lstrip("/")).resolve()
            if static.is_file() and PUBLIC.resolve() in static.parents:
                ctype = "application/javascript" if static.suffix == ".js" else "text/plain"
                self._send(200, ctype, static.read_bytes(), headers)
                return
            if mode == "soft404":
                self._send(200, "text/html", b"<html><body>Not here</body></html>", headers)
                return
            self._send(404, "text/plain", b"not found", headers)

    return Handler


class FakeSite:
    """Runs the fake site on 127.0.0.1 in a background thread."""

    def __init__(
        self,
        mode: str = "bad",
        port: int = 0,
        third_party_origin: str = "",
        *,
        vendor: str = "",
        block_after: int | None = None,
    ) -> None:
        """vendor ("vercel", "cloudflare") makes it answer with that host's headers; with
        block_after, that host's firewall blocks every request after the first block_after."""
        self.files: dict[str, bytes] = {}
        self.changes: dict[str, Any] = {}
        self.portal = Portal("good" if mode == "good" else "bad")
        self.httpd = ThreadingHTTPServer(
            ("127.0.0.1", port),
            make_handler(
                mode,
                third_party_origin,
                vendor,
                block_after,
                files=self.files,
                changes=self.changes,
                portal=self.portal,
            ),
        )
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    def __enter__(self) -> "FakeSite":
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SecFlash fake test site")
    ap.add_argument("--mode", choices=["bad", "good", "soft404"], default="bad")
    ap.add_argument("--host", default="0.0.0.0")  # noqa: S104 (dev container only)
    ap.add_argument("--port", type=int, default=8081)
    args = ap.parse_args()
    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(args.mode))
    print(f"fake test site ({args.mode}) on {args.host}:{args.port}")
    httpd.serve_forever()
