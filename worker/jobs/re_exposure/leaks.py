"""Leak patterns for the DOM exposure checks: secret-key formats run on the page's comments,
attribute values, <head> tags and runtime state (not just its JavaScript), JWT payload decoding
(a Supabase service_role key or an admin token is critical, a Supabase anon key is public by
design), and the key-name lists that say a state field holds a secret, personal data, a role or
an internal address. Hits keep a masked key (first and last 4 characters) and names only.
Uses: patterns/dom_patterns.json (from the 2026-10-14 research), worker.jobs.security.gitleaks.
Used by: worker.jobs.re_exposure.dom, .state, worker.jobs.js_checks.
"""

import json
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from worker.jobs.security.gitleaks import mask, scan_text
from worker.jobs.security.tokens import JWT_LABELS, TIERS, jwt_verdict

PATTERNS_FILE = Path(__file__).parent / "patterns" / "dom_patterns.json"
MAX_SCAN = 1_000_000  # characters per surface
MAX_HITS = 30

# Values that are docs placeholders, not keys.
_PLACEHOLDER = re.compile(
    r"^(?:changeme|change_me|xxx+|\*{3,}|your[_-].*|<[^>]*>|\$\{[^}]*\}|process\.env\..*|"
    r"example|placeholder|dummy|test|null|undefined|none|todo|\.\.\.)$",
    re.I,
)
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{0,1000}")
_JWT_FULL = re.compile(r"^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$")
_JWK_D = re.compile(r'"d"\s*:\s*"[A-Za-z0-9_-]{20,}"')
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_PRIVILEGED = re.compile(r"^(admin\w*|owner|staff|superuser|moderator|editor|manager|root)$", re.I)


@dataclass(frozen=True)
class Pattern:
    id: str
    group: str
    applies_to: frozenset[str]
    regex: re.Pattern[str]
    keywords: tuple[str, ...]
    tier: str
    public: bool
    message: str
    match_on: str
    confirm: dict[str, Any] | None


@lru_cache(maxsize=1)
def _data() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(PATTERNS_FILE.read_text(encoding="utf-8"))
    return data


@lru_cache(maxsize=8)
def patterns(group: str) -> tuple[Pattern, ...]:
    return tuple(
        Pattern(
            id=e["id"],
            group=e["group"],
            applies_to=frozenset(e.get("applies_to", [])),
            regex=re.compile(e["regex"]),
            keywords=tuple(k.lower() for k in e.get("keywords", [])),
            tier=e["tier"],
            public=bool(e.get("public_by_design")),
            message=e.get("message", ""),
            match_on=e.get("match_on", ""),
            confirm=e.get("confirm"),
        )
        for e in _data()["entries"]
        if e["group"] == group
    )


@lru_cache(maxsize=1)
def key_names() -> dict[str, frozenset[str]]:
    """Normalised field names by what they mean (research section 5)."""
    k = _data()["state_key_names"]
    return {
        "secret": frozenset(k["secret_existing_in_dom_py"] + k["secret_add"]["names"]),
        "secret_medium": frozenset(k["secret_medium"]["names"]),
        "never": frozenset(k["never_flag_by_name"]),
        "pii": frozenset(k["pii"]["names"]),
        "role": frozenset(k["role_existing_in_dom_py"] + k["role_add"]["names"]),
        "internal": frozenset(k["internal_infra"]["names"]),
    }


# Personal data that's sensitive even once; the rest (names, phones, addresses) only counts when
# the page carries more than one person's.
SENSITIVE_PII = frozenset(
    {
        "ssn",
        "socialsecuritynumber",
        "dateofbirth",
        "dob",
        "birthdate",
        "creditcard",
        "cardnumber",
        "cvv",
        "iban",
        "passport",
        "taxid",
        "nationalid",
        "driverslicense",
        "salary",
        "bankaccount",
    }
)


def norm(key: str) -> str:
    """Field name as compared with the lists: lower case, letters and digits only."""
    return re.sub(r"[^a-z0-9]", "", key.lower())


def privileged(v: Any) -> bool:
    if v is True:
        return True
    if isinstance(v, str):
        return bool(_PRIVILEGED.match(v))
    return isinstance(v, list) and any(privileged(x) for x in v[:20])


def placeholder(v: str) -> bool:
    return len(v) < 6 or bool(_PLACEHOLDER.match(v.strip()))


def _entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def random_looking(v: str) -> bool:
    """detect-secrets' limits (Apache-2.0): 4.5 bits a character for base64, 3.0 for hex."""
    if not 16 <= len(v) <= 512 or _UUID.match(v) or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", v):
        return False
    limit = 3.0 if re.fullmatch(r"[0-9a-fA-F]+", v) else 4.5
    return _entropy(v) >= limit


def _line_where(wheres: list[str], text: str, pos: int) -> str:
    if not wheres:
        return ""
    return wheres[min(len(wheres) - 1, text.count("\n", 0, pos))]


def scan(text: str, surface: str, wheres: list[str] | None = None) -> list[dict[str, Any]]:
    """Keys and tokens in one surface. text may be several values joined by newlines, with
    wheres[i] naming where line i came from. Each hit: rule, label, masked, where, tier, public
    (a label when the key is meant to be public), and for JWTs the decoded kind and claim names."""
    text = text[:MAX_SCAN]
    if not text.strip():
        return []
    wheres = wheres or []
    lower = text.lower()
    hits: dict[str, dict[str, Any]] = {}

    def add(secret: str, hit: dict[str, Any], pos: int) -> None:
        if placeholder(secret) or len(hits) >= MAX_HITS:
            return
        m = mask(secret)
        if m not in hits or TIERS.index(hit["tier"]) > TIERS.index(hits[m]["tier"]):
            hits[m] = {**hit, "masked": m, "where": _line_where(wheres, text, pos)[:80]}

    for m in JWT.finditer(text):
        v = jwt_verdict(m.group(0))
        if v:
            label = JWT_LABELS[v["kind"]]
            add(
                m.group(0),
                {
                    "rule": "jwt",
                    "label": label,
                    "tier": v["tier"],
                    "public": label if v["public"] else None,
                    "jwt": v,
                },
                m.start(),
            )
    for p in patterns("secret"):
        if surface not in p.applies_to or (p.keywords and not any(k in lower for k in p.keywords)):
            continue
        for m in p.regex.finditer(text):
            groups = [g for g in m.groups() if g]
            secret = groups[0] if groups else m.group(0)
            if JWT.match(secret):
                continue  # decoded above
            if p.id == "jwk-private-key" and not _JWK_D.search(text, max(0, m.start() - 3000)):
                continue  # a public JWK has "kty" too; only one with "d" holds the private part
            hit = {
                "rule": p.id,
                "label": p.id.replace("-", " "),
                "tier": p.tier,
                "public": p.message if p.public else None,
            }
            add(secret, hit, m.start())
    for h in scan_text(text):
        if h["rule"] == "jwt" or h["masked"] in hits:
            continue
        tier = "suspicious" if h["public"] else "medium" if h["test_key"] else "high"
        label = h["description"] or h["rule"]
        if h["rule"] == "stripe-access-token":
            label = "Payment provider secret key (sk_live_/sk_test_)"
        pos = _pos_of_line(text, h["line"])
        hits[h["masked"]] = {
            "rule": h["rule"],
            "label": label[:80],
            "masked": h["masked"],
            "tier": tier,
            "public": h["public"],
            "where": _line_where(wheres, text, pos)[:80],
        }
    return list(hits.values())[:MAX_HITS]


def _pos_of_line(text: str, line: int) -> int:
    pos = 0
    for _ in range(line - 1):
        pos = text.find("\n", pos) + 1
        if pos == 0:
            return len(text)
    return pos


def worst(tiers: list[str]) -> str:
    return max(tiers, key=TIERS.index) if tiers else "suspicious"


# Pattern ids whose matched text is a path, address, ticket or label, safe to show (rule 18 keeps
# credentials and emails out: those only report a count).
SAFE_DETAIL = {
    "comment.commented_out_private_link",
    "comment.private_ip",
    "comment.internal_tool_host",
    "comment.server_path",
    "comment.ticket_ref",
    "comment.build_info",
    "text.environment_banner",
    "meta.environment",
    "meta.build_version",
    "link.points_at_internal_host",
    "meta.csp_report_host",
}
# Not run: the author email is a person's address, and noindex only means something on a start
# page we can't tell apart here.
SKIP = {"meta.author_email", "meta.robots_noindex_live"}
_PLACEHOLDER_FIELD = re.compile(r"\{(\w+)\}")


def _fill(message: str, count: str, example: str) -> str:
    return _PLACEHOLDER_FIELD.sub(
        lambda f: count if f.group(1) == "count" else example or "it", message
    )


def text_patterns(
    texts: list[str], surface: str, keep: Callable[[str, str], bool] | None = None
) -> list[dict[str, Any]]:
    """Comment, text and <head> patterns (research groups comment/meta/text) over a list of
    strings: id, tier, how many strings matched, a safe example, and the message for the user.
    keep(pattern id, matched part) can drop a match the caller knows is harmless."""
    groups = patterns("comment") + patterns("meta") + patterns("text")
    out = []
    for p in groups:
        if surface not in p.applies_to or p.id in SKIP:
            continue
        count, example = 0, ""
        for t in texts:
            low = t[:MAX_SCAN].lower()
            if p.keywords and not any(k in low for k in p.keywords):
                continue
            m = p.regex.search(t[:MAX_SCAN])
            if not m:
                continue
            detail = next((g for g in m.groups() if g), m.group(0))[:80]
            if keep and not keep(p.id, detail):
                continue
            count += 1
            if not example and p.id in SAFE_DETAIL:
                example = detail
        if count:
            message = _fill(p.message, str(count), example)
            out.append(
                {"id": p.id, "tier": p.tier, "count": count, "example": example, "message": message}
            )
    return out
