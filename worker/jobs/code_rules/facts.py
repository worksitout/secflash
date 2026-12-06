"""What the repo does for every route at once, as opposed to inside one handler: a Next.js
middleware (or proxy) file that checks the user or limits requests for the paths its matcher
names, an Express or FastAPI app that mounts a login check or a limiter for all its routes, and
rule files outside the code (vercel.json, Cloudflare, nginx, Terraform) that mention a limit. The
route rules ask this before they report: a route covered here is not reported. Text only. Leans to
covered: any mount that looks like a check counts for every route of its kind.
Uses: re, worker.jobs.code_rules.signals.
Used by: worker.jobs.code_rules, worker.jobs.code_rules.routechecks.
"""

import re
from dataclasses import dataclass, field

from worker.jobs.code_rules import signals

_MATCHER = re.compile(r"matcher\s*:\s*(\[[^\]]*\]|'[^']*'|\"[^\"]*\"|`[^`]*`)", re.S)
_STRING = re.compile(r"""'([^']*)'|"([^"]*)"|`([^`]*)`""")
_LOOKAHEAD = re.compile(r"\(\?!([^)]*)\)")
_USE = re.compile(r"\.use\(")
_INCLUDE = re.compile(r"\.(?:include_router|add_middleware)\(")
_NOT_ROOT = {
    "lib",
    "utils",
    "util",
    "helpers",
    "shared",
    "supabase",
    "server",
    "components",
    "hooks",
}
_MIDDLEWARE_FILE = re.compile(r"(?:^|/)(?:src/)?(?:middleware|proxy)\.(?:ts|js|mjs)$")
_MIDDLEWARE_BODY = re.compile(
    r"NextResponse|NextRequest|clerkMiddleware|authMiddleware|withAuth|export\s+const\s+config"
    r"|next-auth/middleware"
)


@dataclass
class Middleware:
    root: str  # folder of the Next app the file belongs to ("" at the repo root)
    auth: bool
    limiter: bool
    patterns: list[str] | None  # None: no matcher, so every path

    def covers(self, path: str) -> bool:
        if self.patterns is None:
            return True
        return any(_matches(p, path) for p in self.patterns)


@dataclass
class Facts:
    middlewares: list[Middleware] = field(default_factory=list)
    mount_auth: bool = False  # an Express/Hono .use() or FastAPI include_router with a login check
    mount_limit: bool = False  # the same for a limiter
    limiter_config: bool = False  # a rule file outside the code mentions a limit
    vite_roots: set[str] = field(default_factory=set)  # folders of Vite apps ("" for the root)

    def auth_covers(self, rel: str, path: str) -> bool:
        return self.mount_auth or any(
            m.auth and m.covers(path) and _inside(rel, m.root) for m in self.middlewares
        )

    def limit_covers(self, rel: str, path: str) -> bool:
        return (
            self.mount_limit
            or self.limiter_config
            or any(m.limiter and m.covers(path) and _inside(rel, m.root) for m in self.middlewares)
        )


def _inside(rel: str, root: str) -> bool:
    return not root or rel.startswith(root + "/")


def _matches(pattern: str, path: str) -> bool:
    """Whether a Next.js middleware matcher pattern covers a route path."""
    pattern = pattern.strip()
    look = _LOOKAHEAD.search(pattern)
    if look:  # "/((?!_next/static|favicon.ico).*)": everything except the listed starts
        skipped = [s.strip().strip("/") for s in look.group(1).split("|") if s.strip()]
        rest = path.lstrip("/")
        return not any(rest == s or rest.startswith(s + "/") for s in skipped if s)
    regex = re.sub(r"/:\w+\*", "(?:/.*)?", pattern)
    regex = re.sub(r"/:\w+\+", "/.+", regex)
    regex = re.sub(r"/:\w+\??", "/[^/]+", regex)
    try:
        return re.fullmatch(regex, path) is not None
    except re.error:
        return False


def _call_text(text: str, open_at: int, limit: int = 300) -> str:
    return text[open_at : open_at + limit]


def read_file(facts: Facts, rel: str, text: str) -> None:
    """Take what one file says for the whole app into the facts."""
    base = rel.rsplit("/", 1)[-1]
    if base == "package.json" and re.search(r'"vite"\s*:', text):
        facts.vite_roots.add(rel.rpartition("/")[0])
    if re.match(r"vite\.config\.\w+$", base):
        facts.vite_roots.add(rel.rpartition("/")[0])
    if signals.LIMITER_CONFIG_NAMES.search(rel) and signals.LIMITER_CONFIG_WORD.search(text):
        facts.limiter_config = True
    if _MIDDLEWARE_FILE.search(rel) and _MIDDLEWARE_BODY.search(text):
        dirs = rel.split("/")[:-1]
        if dirs and dirs[-1] == "src":
            dirs.pop()
        if len(dirs) <= 2 and not _NOT_ROOT & set(dirs):
            found = _MATCHER.search(text)
            patterns = None
            if found:
                patterns = [
                    next(g for g in m.groups() if g is not None)
                    for m in _STRING.finditer(found.group(1))
                ]
            facts.middlewares.append(
                Middleware(
                    "/".join(dirs),
                    auth=signals.AUTH.search(text) is not None,
                    limiter=signals.LIMITER.search(text) is not None,
                    patterns=patterns,
                )
            )
    for m in _USE.finditer(text):
        args = _call_text(text, m.end()).split(")")[0]
        if not signals.MOUNT_ROUTER.search(args):
            facts.mount_auth |= signals.MOUNT_AUTH.search(args) is not None
            facts.mount_limit |= signals.MOUNT_LIMIT.search(args) is not None
    if rel.endswith(".py"):
        for m in _INCLUDE.finditer(text):
            args = _call_text(text, m.end())
            facts.mount_auth |= (
                "dependencies" in args
                and signals.AUTH.search(args.split("dependencies")[1]) is not None
            ) or (
                m.group(0).endswith("add_middleware(")
                and signals.MOUNT_AUTH.search(args) is not None
            )
            facts.mount_limit |= signals.MOUNT_LIMIT.search(args) is not None
        if re.search(r"DEFAULT_THROTTLE|SlowAPIMiddleware|app\.state\.limiter", text):
            facts.mount_limit = True
