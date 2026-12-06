"""Host patterns for preview apps: the preview addresses an admin approves in advance on a parent
app (myapp-*.vercel.app, pr-*.staging.example.com). A preview whose host matches one starts at
once, also when an AI assistant makes it over MCP.

Rules, so a pattern can never approve someone else's site:
- `*` stands for one or more of a-z, 0-9 and "-" inside one DNS label; it never crosses a dot.
- One `*` at most, never a bare `*`, and the label holding it has at least one fixed character
  (`*.vercel.app` is refused: it would match every Vercel project; `myapp-*.vercel.app` is fine).
- What follows the `*` label is at least two labels (a bare top-level domain like `a-*.com` is
  refused). A shared hosting suffix (vercel.app, netlify.app, pages.dev, a two-part country suffix
  like co.uk) after it is allowed only because the label itself has fixed characters, which the
  rule above already requires. There is no public suffix library in the dependencies, so the list
  of such suffixes is the short one below, used for the error text.
- A pattern without `*` is one exact host.

Matching a pattern is not permission to reach the host: a preview's address still goes through
the SSRF guard (core.targets) like any app's.

Uses: re. Used by: app.services.previews, app.services.app_update (saving patterns), tests.
"""

import re

MAX_PATTERNS = 20
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")
_STAR_LABEL = re.compile(r"^[a-z0-9-]*\*[a-z0-9-]*$")
# Shared hosting and two-part country suffixes (a few common ones, for the explanation only).
SHARED_SUFFIXES = frozenset(
    {
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "workers.dev",
        "github.io",
        "herokuapp.com",
        "onrender.com",
        "fly.dev",
        "web.app",
        "firebaseapp.com",
        "azurewebsites.net",
        "amplifyapp.com",
        "up.railway.app",
        "co.uk",
        "com.au",
        "co.jp",
        "com.br",
    }
)


class PatternInvalid(ValueError):
    """A pattern that can't be saved; the message says why in plain words."""


def clean(raw: str) -> str:
    """Check one pattern and return it in its stored form (lower case, no scheme or path)."""
    p = raw.strip().lower()
    p = re.sub(r"^https?://", "", p).split("/", 1)[0].rstrip(".")
    if not p:
        raise PatternInvalid("A pattern can't be empty.")
    if p == "*" or set(p) <= {"*", "."}:
        raise PatternInvalid(f"{raw.strip()!r}: a bare * would match any site.")
    if ":" in p or "@" in p:
        raise PatternInvalid(f"{raw.strip()!r}: give a host name only, without a port.")
    if p.count("*") > 1:
        raise PatternInvalid(f"{raw.strip()!r}: use one * at most.")
    labels = p.split(".")
    if len(labels) < 2 or any(not lab for lab in labels):
        raise PatternInvalid(f"{raw.strip()!r} isn't a host name like pr-*.example.com.")
    star = next((i for i, lab in enumerate(labels) if "*" in lab), None)
    for i, lab in enumerate(labels):
        if i == star:
            if not _STAR_LABEL.match(lab) or len(lab) > 63:
                raise PatternInvalid(f"{raw.strip()!r}: {lab!r} isn't a valid label.")
        elif not _LABEL.match(lab) or len(lab) > 63:
            raise PatternInvalid(f"{raw.strip()!r}: {lab!r} isn't a valid label.")
    if star is None:
        return p
    if labels[star] == "*":
        rest = ".".join(labels[star + 1 :])
        shared = " (a shared hosting address)" if rest in SHARED_SUFFIXES else ""
        raise PatternInvalid(
            f"{raw.strip()!r}: * needs a fixed part in its label, like myapp-*.{rest}, so it "
            f"can't match other people's sites on {rest}{shared}."
        )
    rest_labels = labels[star + 1 :]
    if len(rest_labels) < 2:
        raise PatternInvalid(
            f"{raw.strip()!r}: after the * label give the domain with at least two parts, like "
            "pr-*.example.com."
        )
    return p


def clean_all(raw: list[str]) -> list[str]:
    """Check a whole list (duplicates dropped, order kept). PatternInvalid names the first bad
    one."""
    out = list(dict.fromkeys(clean(r) for r in raw if r.strip()))
    if len(out) > MAX_PATTERNS:
        raise PatternInvalid(f"At most {MAX_PATTERNS} patterns.")
    return out


def to_regex(pattern: str) -> re.Pattern[str]:
    """The pattern as a regex matching a whole host name; `*` never matches a dot."""
    prefix, star, suffix = pattern.partition("*")
    if not star:
        return re.compile(re.escape(pattern))
    return re.compile(re.escape(prefix) + "[a-z0-9-]+" + re.escape(suffix))


def matches(host: str, pattern: str) -> bool:
    return to_regex(pattern).fullmatch(host.strip().rstrip(".").lower()) is not None


def first_match(host: str, patterns: list[str]) -> str | None:
    """The first saved pattern this host matches, or None. Patterns that no longer pass the
    rules (saved before a rule changed) never match."""
    for p in patterns or []:
        try:
            ok = clean(p) == p
        except PatternInvalid:
            ok = False
        if ok and matches(host, p):
            return p
    return None
