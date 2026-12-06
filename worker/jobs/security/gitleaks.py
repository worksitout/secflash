"""Finds leaked keys in JS using gitleaks' rule set (MIT): regex, keywords, entropy and
allow-lists. Keys meant to be public (Stripe pk_, Google browser keys) are labelled so.
The full key is never stored: only its first and last 4 characters.

Uses: worker/data/gitleaks/gitleaks.toml + secflash-extra.toml (AI and payment vendors gitleaks
doesn't ship, see that file for sources), tomllib, .tokens (JWT payloads).
Used by: worker.jobs.js_checks, worker.jobs.re_exposure.leaks, worker.jobs.secret_head.
"""

import contextlib
import math
import re
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from worker.jobs.security.tokens import jwt_verdict

_RULES_DIR = Path(__file__).resolve().parents[2] / "data" / "gitleaks"
RULES_FILE = _RULES_DIR / "gitleaks.toml"
EXTRA_RULES_FILE = _RULES_DIR / "secflash-extra.toml"
MAX_PER_FILE = 15
# Prefixes of keys that are public by design but should have restrictions set.
PUBLIC_BY_DESIGN = {
    "pk_live_": "Stripe publishable key",
    "pk_test_": "Stripe publishable test key",
    "AIza": "Google browser API key (Maps, Firebase)",
    "phc_": "PostHog project key (browser)",
}


def go_to_python_regex(pattern: str) -> str:
    """Translate RE2 bits Python's re lacks: inline (?i) mid-pattern and \\z."""
    pattern = pattern.replace(r"\z", r"\Z")
    if pattern.startswith("(?i)"):
        return "(?i)" + pattern[4:].replace("(?i)", "")
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("(?i)", i):
            # (?i) applies to the rest of the current group: wrap that part in (?i:...).
            end = _group_end(pattern, i + 4)
            out.append("(?i:" + pattern[i + 4 : end] + ")")
            i = end
            continue
        out.append(pattern[i])
        if pattern[i] == "\\" and i + 1 < len(pattern):
            out.append(pattern[i + 1])
            i += 2
            continue
        i += 1
    return "".join(out)


def _group_end(p: str, start: int) -> int:
    depth = 0
    in_class = False
    i = start
    while i < len(p):
        c = p[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                return i
            depth -= 1
        i += 1
    return len(p)


@dataclass
class Rule:
    id: str
    description: str
    regex: re.Pattern[str]
    keywords: list[str]
    entropy: float | None
    secret_group: int | None
    allow_regexes: list[re.Pattern[str]] = field(default_factory=list)
    stopwords: list[str] = field(default_factory=list)


@lru_cache
def load_rules() -> tuple[list[Rule], list[re.Pattern[str]], list[str]]:
    data = tomllib.loads(RULES_FILE.read_text(encoding="utf-8"))
    raw_rules = list(data.get("rules", []))
    if EXTRA_RULES_FILE.exists():
        raw_rules += tomllib.loads(EXTRA_RULES_FILE.read_text(encoding="utf-8")).get("rules", [])
    rules = []
    for r in raw_rules:
        if "regex" not in r:
            continue  # path-only rules don't apply to JS content
        try:
            rx = re.compile(go_to_python_regex(r["regex"]))
        except re.error:
            continue
        allow: list[re.Pattern[str]] = []
        stop: list[str] = []
        for al in r.get("allowlists", []) + ([r["allowlist"]] if "allowlist" in r else []):
            for a in al.get("regexes", []):
                with contextlib.suppress(re.error):
                    allow.append(re.compile(go_to_python_regex(a)))
            stop += [s.lower() for s in al.get("stopwords", [])]
        rules.append(
            Rule(
                id=r["id"],
                description=r.get("description", ""),
                regex=rx,
                keywords=[k.lower() for k in r.get("keywords", [])],
                entropy=r.get("entropy"),
                secret_group=r.get("secretGroup"),
                allow_regexes=allow,
                stopwords=stop,
            )
        )
    g = data.get("allowlist", {})
    g_rx = []
    for a in g.get("regexes", []):
        with contextlib.suppress(re.error):
            g_rx.append(re.compile(go_to_python_regex(a)))
    return rules, g_rx, [s.lower() for s in g.get("stopwords", [])]


def shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def mask(secret: str) -> str:
    return f"{secret[:4]}…{secret[-4:]}" if len(secret) > 10 else "…"


def public_label(secret: str) -> str | None:
    for prefix, label in PUBLIC_BY_DESIGN.items():
        if secret.startswith(prefix):
            return label
    return None


def _secret_of(rule: Rule, m: re.Match[str]) -> str:
    if rule.secret_group is not None and rule.secret_group <= (rule.regex.groups or 0):
        return m.group(rule.secret_group) or m.group(0)
    if rule.regex.groups:
        return next((g for g in m.groups() if g), m.group(0))
    return m.group(0)


def rule_secrets(text: str, rule_id: str) -> list[str]:
    """Raw keys one rule matches in text, for an in-memory comparison only (the code scan's
    "still in the newest commit" check). Callers must never store or log them."""
    rules, _, _ = load_rules()
    rule = next((r for r in rules if r.id == rule_id), None)
    if rule is None:
        return []
    return [_secret_of(rule, m) for m in rule.regex.finditer(text)]


def scan_text(text: str) -> list[dict[str, Any]]:
    """Returns hits: rule id, description, masked key, line number, public-by-design label."""
    rules, g_allow, g_stop = load_rules()
    lower = text.lower()
    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for rule in rules:
        if rule.keywords and not any(k in lower for k in rule.keywords):
            continue
        for m in rule.regex.finditer(text):
            secret = _secret_of(rule, m)
            if rule.entropy and shannon(secret) < rule.entropy:
                continue
            sl = secret.lower()
            if any(s in sl for s in rule.stopwords + g_stop):
                continue
            if any(a.search(secret) for a in rule.allow_regexes + g_allow):
                continue
            key = (rule.id, secret)
            if key in seen:
                continue
            seen.add(key)
            # An AIza key is a public browser key on its own, but a secret when used against the
            # Gemini API (the google-gemini-api-key rule only fires near the generativelanguage
            # host), so there it is not public by design.
            is_gemini = rule.id == "google-gemini-api-key"
            hits.append(
                {
                    "rule": rule.id,
                    "description": rule.description,
                    "masked": mask(secret),
                    "line": text.count("\n", 0, m.start()) + 1,
                    "public": None if is_gemini else public_label(secret),
                    "test_key": "_test_" in secret or "test" in rule.id,
                    "jwt": jwt_verdict(secret) if rule.id == "jwt" else None,
                    "_secret": secret,
                }
            )
            if len(hits) >= MAX_PER_FILE:
                break
        if len(hits) >= MAX_PER_FILE:
            break
    # When a key is the Gemini one, drop the public-by-design rows for the same key so it is shown
    # once, as the secret it is.
    gem = {h["_secret"] for h in hits if h["rule"] == "google-gemini-api-key"}
    hits = [h for h in hits if h["rule"] == "google-gemini-api-key" or h["_secret"] not in gem]
    for h in hits:
        del h["_secret"]
    return hits
