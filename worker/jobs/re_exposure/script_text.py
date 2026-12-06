"""What one script's text shows a reverse engineer, read without running it: its source map
reference (and a map's contents), whether it is readable or obfuscated, leftover comments and
console calls, internal hosts, private-looking routes, a development build, signing done in the
browser and WebMCP tools. Pure functions over text: nothing is fetched and nothing is stored.
Uses: .parse (HOLE). Used by: worker.jobs.re_exposure (static, dom, state), tests.
"""

import base64
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

from worker.jobs.re_exposure import parse

MIN_READABLE_BYTES = 1_000
# Inline <script> blocks below this are snippets (JSON-LD, config, an analytics tag, a framework's
# bootstrap), written by hand and not the production bundle, so they're never "not minified".
MIN_INLINE_BUNDLE_BYTES = 10_000

_MAP_REF = re.compile(r"[/][/*][#@]\s*sourceMappingURL=([^\s*'\"]+)")
_DEV_COMMENT = re.compile(r"(?://|/\*)\s*(TODO|FIXME|HACK|XXX)\b[^\n]{0,80}")
_CONSOLE = re.compile(r"\bconsole\.(?:log|debug|info|trace)\s*\(|\bdebugger\s*;")
_URL = re.compile(r"""\b(?:https?|wss?)://([A-Za-z0-9.-]+|\[[0-9a-fA-F:]+\])(?::\d+)?""")
_INTERNAL_LABEL = re.compile(
    r"^(staging|stage|stg|dev|develop|internal|intranet|admin|qa|uat|test)\b"
)
_INTERNAL_TLD = (".internal", ".local", ".lan", ".corp", ".intranet", ".localdomain")
_IGNORED_HOSTS = {"localhost.example", "example.com", "example.org", "test.example"}
# An optional /api or /v1 prefix: minifiers keep string literals, and fetch("/api/admin/...")
# names the same private area as a router path does.
_PRIVATE_ROUTE = re.compile(
    r"""["'`](/(?:api/|v\d+/)*(?:admin|internal|debug|staff|superuser|backoffice|back-office|"""
    r"""manage|ops)"""
    r"""(?:/[\w\-:./]*)?)["'`]"""
)
_DEV_BUILD = re.compile(
    r"react-dom\.development|react\.development\.js|You are running Vue in development mode|"
    r"__REACT_DEVTOOLS_GLOBAL_HOOK__\.supportsFiber.*development|/@vite/client|"
    r"next/dist/client/dev/|webpack-dev-server/client"
)
_SIGNING = re.compile(
    r"crypto\.subtle\.sign\s*\(|createHmac\s*\(|HmacSHA(?:1|256|512)|"
    # Minifiers rename createHmac and the secret's variable; the call shape survives:
    # o("sha256",c) is an HMAC with key c. Web Crypto HMAC keys name the algorithm.
    # Lowercase only: Web Crypto's digest("SHA-256", data) is a plain hash, not a signature.
    r"""(?-i:[\w$]\(\s*["']sha(?:1|256|384|512)["']\s*,\s*[\w$"'])|name\s*:\s*["']HMAC["']|"""
    r"""\b(?:signing|sign|hmac|api|app)_?(?:secret|salt)\s*[:=]\s*["'][^"']{8,}["']""",
    re.IGNORECASE,
)
# javascript-obfuscator names (_0x1a2b3c), Dean Edwards' packer, and strings written as \xNN.
_OBF_NAME = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_PACKER = re.compile(r"eval\(function\(p,a,c,k,e,[dr]\)")
_HEX_ESCAPE = re.compile(r"\\x[0-9a-fA-F]{2}")
MIN_OBF_NAMES = 20
_WEBMCP = re.compile(r"navigator\.modelContext|\bregisterTool\s*\(|\bprovideContext\s*\(")
_TOOL_NAME = re.compile(r"""\bname\s*:\s*["']([\w.-]{2,64})["']""")


def map_reference(text: str) -> str | None:
    """The last sourceMappingURL comment in a script (the one browsers use), or None."""
    refs = _MAP_REF.findall(text[-5000:]) or _MAP_REF.findall(text)
    return refs[-1] if refs else None


def parse_map(raw: bytes) -> dict[str, Any] | None:
    """Summary of a source map: how many original files, whether it carries their full source,
    and a few file names. None when it isn't a source map."""
    try:
        m = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(m, dict) or "mappings" not in m:
        return None
    sources = [s for s in (m.get("sources") or []) if isinstance(s, str)]
    own = [s for s in sources if "node_modules" not in s and "webpack/bootstrap" not in s]
    contents = m.get("sourcesContent") or []
    return {
        "sources": len(sources),
        "own_sources": len(own),
        "has_content": any(isinstance(c, str) and c.strip() for c in contents),
        "examples": [s[-120:] for s in own[:5]],
    }


def inline_map(ref: str) -> bytes | None:
    """The map inside a data: URI (an inline source map), or None for a normal URL."""
    if not ref.startswith("data:"):
        return None
    head, _, payload = ref.partition(",")
    try:
        return base64.b64decode(payload) if ";base64" in head else payload.encode()
    except ValueError:
        return None


def readability(text: str) -> dict[str, float]:
    """Signals that code wasn't minified: short lines, lots of whitespace, long names."""
    lines = text.splitlines() or [text]
    avg_line = len(text) / len(lines)
    ws = sum(1 for ch in text if ch in " \t\n") / max(1, len(text))
    names = re.findall(r"\b(?:function|const|let|var)\s+([A-Za-z_$][\w$]*)", text)
    avg_name = sum(len(n) for n in names) / len(names) if names else 0.0
    return {"avg_line": round(avg_line, 1), "whitespace": round(ws, 3), "avg_name": avg_name}


def is_readable(text: str, *, inline: bool = False) -> bool:
    """Whether a script reads like unminified source. An inline script is judged only from
    MIN_INLINE_BUNDLE_BYTES: a small one is a hand-written snippet, not the build's output."""
    if len(text) < (MIN_INLINE_BUNDLE_BYTES if inline else MIN_READABLE_BYTES):
        return False
    r = readability(text)
    return r["avg_line"] < 120 and r["whitespace"] > 0.12 and r["avg_name"] >= 4


def is_obfuscated(text: str) -> bool:
    """Whether a script hides its strings and names (javascript-obfuscator, a packer). Regex
    can't see into these, so they count as unread, not clean. Tools like webcrack undo them."""
    if len(text) < MIN_READABLE_BYTES // 2:
        return False
    if _PACKER.search(text) or len(_OBF_NAME.findall(text)) >= MIN_OBF_NAMES:
        return True
    # A fifth or more of the file written as \xNN escapes
    return len(_HEX_ESCAPE.findall(text)) * 4 * 5 >= len(text)


def dev_notes(text: str) -> dict[str, Any]:
    """Developer comments (TODO, FIXME...) and console/debugger calls. Licence comments (/*!)
    don't count."""
    notes = [m.group(0).strip()[:100] for m in _DEV_COMMENT.finditer(text)]
    return {"comments": len(notes), "console": len(_CONSOLE.findall(text)), "examples": notes[:3]}


def _internal_host(host: str, app_host: str) -> bool:
    host = host.strip("[]").lower().rstrip(".")
    if not host or host == app_host or host in _IGNORED_HOSTS:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # localhost is left out: libraries ship it as a dev default (supabase-js has
        # http://localhost:9999), and it points an attacker at nothing they can reach.
        return host.endswith(_INTERNAL_TLD) or bool(_INTERNAL_LABEL.match(host))
    return (ip.is_private or ip.is_link_local) and not ip.is_loopback


def internal_hosts(text: str, app_host: str) -> list[str]:
    found = {m.group(1).lower() for m in _URL.finditer(text)}
    return sorted(h for h in found if _internal_host(h, app_host.lower()))[:10]


_PRIVATE_SEGMENTS = {
    "admin",
    "internal",
    "debug",
    "staff",
    "superuser",
    "backoffice",
    "back-office",
    "manage",
    "ops",
}


def is_private_path(url: str) -> bool:
    """Whether any folder in a URL's path names a private area (/api/v1/admin/users)."""
    path = urlsplit(url.replace(parse.HOLE, "x")).path.lower()
    return any(seg in _PRIVATE_SEGMENTS for seg in path.split("/"))


def private_routes(text: str, revealed: dict[str, list[Any]] | None = None) -> list[str]:
    """Private-looking routes in a script: quoted paths that start with one (regex), plus any
    route or API call the parser found with a private folder anywhere in its path."""
    found = {m.group(1) for m in _PRIVATE_ROUTE.finditer(text)}
    if revealed:
        found |= {r for r in revealed["routes"] if is_private_path(r)}
        found |= {e["url"] for e in revealed["endpoints"] if is_private_path(e["url"])}
    return sorted(found)[:15]


def is_dev_build(text: str) -> bool:
    return bool(_DEV_BUILD.search(text))


def signing_hits(text: str) -> list[str]:
    return sorted({m.group(0)[:60] for m in _SIGNING.finditer(text)})[:5]


def webmcp_tools(text: str) -> tuple[bool, list[str]]:
    """Whether the script declares WebMCP tools, and the tool names it can see near them."""
    hits = list(_WEBMCP.finditer(text))
    if not hits:
        return False, []
    names: set[str] = set()
    for h in hits:
        names.update(_TOOL_NAME.findall(text[h.start() : h.start() + 2000]))
    return True, sorted(names)[:20]
