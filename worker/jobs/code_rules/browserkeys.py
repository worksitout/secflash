"""A Supabase service_role key where it reaches the browser, read from the repo as text. Three
signs: a variable with a public prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, PUBLIC_, EXPO_PUBLIC_...)
whose name holds SERVICE_ROLE, in code or in an .env file (the framework copies it into the
bundle, so this one is a fact); a file that starts with "use client" or is a Vue/Svelte component
and names the service key; and, in a Vite app, a file under src/ that names it (Vite has no
server side there). Comments are ignored. The key's value is never read or stored, only the
name and the line. Misses a client file that gets the key from a helper in another file.
Uses: re, worker.jobs.code_rules.model, core.findings. Used by: worker.jobs.code_rules.
"""

import re

from worker.jobs.code_rules.model import Place

KIND = "service_key_client"
_PUBLIC_VAR = re.compile(
    r"\b((?:NEXT_PUBLIC|VITE|REACT_APP|VUE_APP|NUXT_PUBLIC|EXPO_PUBLIC|GATSBY|PLASMO_PUBLIC|PUBLIC)"
    r"_[A-Za-z0-9_]*SERVICE_?ROLE[A-Za-z0-9_]*)"
)
_SERVICE = re.compile(r"(?i)service[_-]?role")
_USE_CLIENT = re.compile(r"""\A\s*(?:(?://[^\n]*|/\*.*?\*/)\s*)*['"]use client['"]""", re.S)
_CLIENT_USE = re.compile(
    r"""\bcreate(?:Browser|Server)?Client\s*\(|['"]apikey['"]|\bapikey\s*:""", re.IGNORECASE
)
_SERVER_ONLY = re.compile(r"""['"]server-only['"]|['"]use server['"]""")
_TEST_FILE = re.compile(r"(?i)(?:\.(?:test|spec|stories)\.|/__tests__/|/tests?/|/e2e/|/scripts?/)")
_SERVER_DIR = re.compile(r"(?i)/(?:server|api|functions|backend|edge)/")
_COMPONENT = (".vue", ".svelte")
CLIENT_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte")


def strip_comments(text: str) -> str:
    """The text without JavaScript comments, newlines kept so line numbers hold."""

    def blank(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    text = re.sub(r"/\*.*?\*/", blank, text, flags=re.S)
    return re.sub(r"(?m)(?<![:\w'\"`/])//[^\n]*", "", text)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def env_places(rel: str, text: str) -> list[Place]:
    """A public-prefixed service_role variable set in an .env file."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#"):
            continue
        m = _PUBLIC_VAR.match(re.sub(r"^\s*(?:export\s+)?", "", raw))
        if m:
            out.append(Place(KIND, rel, n, f"{m.group(1)} is set in {rel.rsplit('/', 1)[-1]}"))
    return out


def code_places(rel: str, text: str) -> tuple[list[Place], int | None]:
    """(places for this file, the line of a plain service_role mention that would count in a Vite
    app's src/ folder, or None). The caller decides the Vite part once it has seen every file."""
    if _TEST_FILE.search(rel):
        return [], None
    clean = strip_comments(text)
    public = list(_PUBLIC_VAR.finditer(clean))
    out = [
        Place(KIND, rel, _line(clean, m.start()), f"{m.group(1)} is copied into the browser bundle")
        for m in public
    ]
    if out or _SERVER_ONLY.search(clean):
        return out, None
    spans = [(m.start(), m.end()) for m in public]
    plain = next(
        (m for m in _SERVICE.finditer(clean) if not any(a <= m.start() < b for a, b in spans)),
        None,
    )
    if plain is None or not _CLIENT_USE.search(clean):
        return [], None  # prose or a message that names the key, not code that builds a client
    line = _line(clean, plain.start())
    if rel.endswith(_COMPONENT) or _USE_CLIENT.match(text):
        return [Place(KIND, rel, line, "client code names the service_role key")], None
    return [], line


def vite_place(rel: str, line: int) -> Place | None:
    """The place for a file under a Vite app's src/ that names the service key, unless it sits in a
    folder that runs on a server."""
    if _SERVER_DIR.search(f"/{rel}"):
        return None
    return Place(KIND, rel, line, "a Vite app's src/ code names the service_role key")
