"""Masks text before it leaves the database for somewhere less private (an issue tracker, an email
digest): every line naming a cookie, token, key, password or session is hidden, and emails, JWTs,
bearer tokens, private key blocks, query values and long opaque strings are replaced, then the
text is capped.

Uses: re. Used by: app.services.digest_content, worker.jobs.github_issue_text, tests.
"""

import re

_SENSITIVE_KEY = re.compile(
    r"(authori[sz]ation|cookie|token|secret|passw|pwd|api[_-]?key|apikey|session|bearer|"
    r"private[_-]?key|credential|signature|\bhar\b|x-api-key|access[_-]?key)",
    re.IGNORECASE,
)
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # JSON Web Tokens.
    (re.compile(r"eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*"), "[token]"),
    # "Bearer abc...", "Basic abc...".
    (re.compile(r"\b(Bearer|Basic)\s+[\w\-.~+/=]{8,}", re.IGNORECASE), r"\1 [hidden]"),
    # Private key blocks.
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.S
        ),
        "[private key]",
    ),
    # Email addresses (personal data; the type is enough).
    (re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"), "[email]"),
    # Query string values: keep the names, drop what they carry.
    (re.compile(r"([?&][\w.\-\[\]]{1,40})=[^&\s#\"']+"), r"\1=…"),
    # key=value / key: value pairs whose name is sensitive, inside a longer line.
    (
        re.compile(
            r"((?:access|api|auth|secret|session|refresh|id)[_-]?(?:key|token|secret)?\s*[=:]\s*)"
            r"[\"']?[^\s\"',;&]{6,}",
            re.IGNORECASE,
        ),
        r"\1[hidden]",
    ),
    # Long opaque strings (hashes, keys, ids): 32+ letters/digits with no spaces.
    (re.compile(r"\b[A-Za-z0-9+/_\-]{32,}={0,2}"), "[long value]"),
]


def mask(text: str, cap: int) -> str:
    """Text safe to send: sensitive lines hidden, tokens and personal data replaced, capped."""
    out: list[str] = []
    for line in (text or "").splitlines():
        head, sep, _ = line.partition(":")
        if sep and len(head) <= 60 and _SENSITIVE_KEY.search(head):
            out.append(f"{head}: [hidden]")
            continue
        for pattern, repl in _PATTERNS:
            line = pattern.sub(repl, line)
        out.append(line)
    joined = "\n".join(out).strip()
    return joined if len(joined) <= cap else joined[: cap - 1].rstrip() + "…"
