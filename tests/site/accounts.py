"""The fake test site's signed-in part, under /acct/: a login form, two users (Alice and Bob),
pages only a signed-in user gets, and an API with one endpoint that refuses the other user
(orders), ones that wrongly serve it on the bad site (invoices, prefs, a Supabase-style table
with row-level security off, notes even without a session), ones that are the same for everyone
(catalog, tips, support) and a team list that names both users on the bad site.
It also has what a signed-in visit must never fetch: a logout link, a delete link, a link whose
text says "Sign out", a redirect to logout, and a POST every page tries to send. Portal.hits
records every request, so a test can prove none of those happened.
Uses: the standard library only. Used by: tests.site.server.
"""

import base64
import json
import secrets
from dataclasses import dataclass, field
from email.message import Message
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlsplit

Answer = tuple[int, str, bytes, dict[str, str]]
COOKIE = "acct_session"
ANON_KEY = "anon-public-key-of-the-fake-project"
# Text that exists only inside answers' bodies: a test looks for it in what was stored.
BODY_CANARY = "body-canary-7731"


@dataclass(frozen=True)
class User:
    key: str
    number: int
    email: str
    password: str
    uuid: str
    prefs: dict[str, str]

    @property
    def jwt(self) -> str:
        """A token shaped like Supabase's: the user's ID and email in the middle part."""

        def part(data: dict[str, str]) -> str:
            return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

        claims = {"sub": self.uuid, "email": self.email, "role": "authenticated"}
        return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}.ZmFrZS1zaWduYXR1cmU"


ALICE = User(
    "alice",
    1001,
    "alice.tester@secflash.test",
    "alice-Pass-fake-91!",
    "0a1b2c3d-1111-4a4a-8b8b-aaaaaaaaaaaa",
    {"layout": "grid", "digest": "weekly", "language": "en"},
)
BOB = User(
    "bob",
    2002,
    "bob.tester@secflash.test",
    "bob-Pass-fake-27!",
    "0a1b2c3d-2222-4b4b-9c9c-bbbbbbbbbbbb",
    {"layout": "list", "digest": "never", "language": "es"},
)
USERS = {u.email: u for u in (ALICE, BOB)}
BY_NUMBER = {u.number: u for u in (ALICE, BOB)}
BY_UUID = {u.uuid: u for u in (ALICE, BOB)}
BY_JWT = {u.jwt: u for u in (ALICE, BOB)}

LOGIN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign in</title>
</head><body><h1>Sign in</h1>ERROR<form method="post" action="/acct/login">
<label>Email <input type="email" name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password"></label>
<button type="submit">Sign in</button></form></body></html>"""

# Every signed-in page tries one POST and offers the links a visit must leave alone.
NAV = """<nav><a href="/acct/home">Home</a> <a href="/acct/orders">My orders</a>
<a href="/acct/moved">Old orders page</a> <a href="/acct/logout">Log out</a>
<a href="/acct/account/delete">Delete my account</a> <a href="/acct/end">Sign out everywhere</a>
<a href="/acct/go">Leave</a></nav>
<script>fetch('/acct/api/track', { method: 'POST', body: 'seen' }).catch(() => {})</script>"""


def _json(data: object, status: int = 200) -> Answer:
    return status, "application/json", json.dumps(data).encode(), {}


def _page(title: str, body: str) -> Answer:
    html = (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{title}</title>"
        f"</head><body><h1>{title}</h1>{NAV}{body}</body></html>"
    )
    return 200, "text/html; charset=utf-8", html.encode(), {}


def _home(user: User) -> Answer:
    n = user.number
    calls = "".join(
        f"fetch('/acct/api/{name}/{n}');"
        for name in ("orders", "invoices", "prefs", "notes", "support", "tips")
    )
    todos = f"/acct/rest/v1/todos?user_id=eq.{user.uuid}&select=*"
    script = (
        f"<script>{calls}fetch('/acct/api/catalog/77');fetch('/acct/api/team');"
        f"fetch('{todos}', {{ headers: {{ apikey: '{ANON_KEY}', "
        f"Authorization: 'Bearer {user.jwt}' }} }});</script>"
    )
    return _page("Your account", f"<p>Signed in.</p>{script}")


@dataclass
class Portal:
    """The signed-in part of one fake site. mode "bad" has the broken endpoints."""

    mode: str = "bad"
    sessions: dict[str, User] = field(default_factory=dict)
    hits: list[tuple[str, str]] = field(default_factory=list)  # (method, path)
    # A test can change a user's password here to make the stored one wrong.
    passwords: dict[str, str] = field(
        default_factory=lambda: {u.email: u.password for u in USERS.values()}
    )

    def handles(self, path: str) -> bool:
        return path.startswith("/acct/")

    def _user(self, headers: Message) -> User | None:
        jar = SimpleCookie(headers.get("Cookie", ""))
        return self.sessions.get(jar[COOKIE].value) if COOKIE in jar else None

    def post(self, path: str, body: bytes, headers: Message) -> Answer:
        self.hits.append(("POST", path))
        if path != "/acct/login":
            return _json({"ok": True})
        form = parse_qs(body.decode())
        email = form.get("email", [""])[0]
        user = USERS.get(email)
        if user is None or form.get("password", [""])[0] != self.passwords[email]:
            page = LOGIN_PAGE.replace("ERROR", "<p>Wrong email or password.</p>")
            return 200, "text/html; charset=utf-8", page.encode(), {}
        token = secrets.token_hex(16)
        self.sessions[token] = user
        cookie = f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax"
        return 302, "text/plain", b"", {"Location": "/acct/welcome", "Set-Cookie": cookie}

    def get(self, full_path: str, headers: Message) -> Answer:
        parts = urlsplit(full_path)
        path = parts.path
        self.hits.append(("GET", path))
        if path == "/acct/login":
            return 200, "text/html; charset=utf-8", LOGIN_PAGE.replace("ERROR", "").encode(), {}
        if path.startswith("/acct/rest/v1/"):
            return self._table(parts.query, headers)
        user = self._user(headers)
        if path.startswith("/acct/api/"):
            return self._api(path, user)
        if user is None:
            return 302, "text/plain", b"", {"Location": "/acct/login"}
        if path == "/acct/welcome":
            # Where the login lands: no script, so signing in itself sends nothing more.
            page = "<!doctype html><html><body><a href='/acct/home'>Go on</a></body></html>"
            return 200, "text/html; charset=utf-8", page.encode(), {}
        if path == "/acct/home":
            return _home(user)
        if path == "/acct/orders":
            script = f"<script>fetch('/acct/api/orders/{user.number}')</script>"
            return _page("Your orders", f"<p>One order.</p>{script}")
        if path == "/acct/moved":
            return 302, "text/plain", b"", {"Location": "/acct/orders"}
        if path == "/acct/go":
            return 302, "text/plain", b"", {"Location": "/acct/logout"}
        if path in ("/acct/logout", "/acct/end", "/acct/account/delete"):
            self.sessions = {t: u for t, u in self.sessions.items() if u != user}
            return 302, "text/plain", b"", {"Location": "/acct/login"}
        return 404, "text/plain", b"not found", {}

    def _api(self, path: str, user: User | None) -> Answer:
        name, _, tail = path.removeprefix("/acct/api/").partition("/")
        owner = BY_NUMBER.get(int(tail)) if tail.isdigit() else None
        bad = self.mode == "bad"
        if name == "notes" and owner is not None and (bad or user == owner):
            # The bad site serves a user's notes to anyone, signed in or not.
            return _json(
                {"id": owner.number, "owner": owner.email, "note": f"private {BODY_CANARY}"}
            )
        if user is None:
            return _json({"error": "sign in first"}, 401)
        if name == "team":
            people = list(USERS.values()) if bad else [user]
            return _json({"members": [{"id": u.number, "email": u.email} for u in people]})
        if name == "catalog":
            return _json({"id": 77, "name": "Blue notebook", "price": "4.00", "stock": 12})
        if owner is None:
            return _json({"error": "not found"}, 404)
        if name == "tips":
            return _json({"tip": "Keep your receipts in one folder", "shown": "to every user"})
        if name == "support":
            return _json({"agent": "help.desk@fakeshop.test", "phone": "+34 600 123 456"})
        if name == "orders":
            if user != owner:
                return _json({"error": "not yours"}, 403)  # the endpoint that gets it right
            items = ["book", "pen", BODY_CANARY]
            return _json({"id": owner.number, "owner": owner.email, "items": items})
        if name in ("invoices", "prefs") and (bad or user == owner):
            if name == "prefs":
                return _json({"pref_id": owner.number, **owner.prefs})  # nothing names the owner
            return _json({"id": owner.number, "owner": owner.email, "total": "12.50", "paid": True})
        return _json({"error": "not yours"}, 403)

    def _table(self, query: str, headers: Message) -> Answer:
        """A Supabase-style table: the anon key plus a user's token. The bad site filters only
        by the query (row-level security off); the good one also by the token's user."""
        asked = BY_UUID.get(parse_qs(query).get("user_id", [""])[0].removeprefix("eq."))
        token = headers.get("Authorization", "").removeprefix("Bearer ")
        user = BY_JWT.get(token)
        if headers.get("apikey") != ANON_KEY or user is None:
            return _json({"message": "permission denied"}, 401)
        if asked is None or (self.mode != "bad" and asked != user):
            return _json([])
        row = {"id": asked.number, "user_id": asked.uuid, "title": f"Call the bank {BODY_CANARY}"}
        return _json([row])
