"""Confidence: how sure a finding is true. Four levels (proven, strong, plausible, weak), a
one-line reason and, where it applies, what is missing for a higher level. No AI and no points:
each kind of finding has an ordered rule list over what the scans store, and the first rule that
matches decides. Confidence never changes severity. The rule lists are in core.confidence_rules.
Uses: core.confidence_rules, core.confidence_facts. Used by: app.services (findings, confidence,
reports), app.schemas.findings, app.mcptools.common, the 0068 migration, tests.
"""

from typing import Any, NamedTuple

from core.confidence_facts import Facts
from core.confidence_rules import (
    KINDS,
    PLAUSIBLE,
    PROVEN,
    STRONG,
    UNKNOWN,
    UNKNOWN_KIND,
    WEAK,
    Kind,
)

__all__ = [
    "KINDS",
    "LEVELS",
    "PLAUSIBLE",
    "PROVEN",
    "STRONG",
    "WEAK",
    "WORDS",
    "Confidence",
    "assess",
    "kind_of",
    "word",
]

WORDS = {PROVEN: "proven", STRONG: "strong", PLAUSIBLE: "plausible", WEAK: "weak"}
LEVELS = {word: level for level, word in WORDS.items()}


class Confidence(NamedTuple):
    level: int
    reason: str
    hint: str  # what is missing for a higher level; "" when nothing recorded could raise it


def kind_of(check_id: str) -> Kind:
    for kind in KINDS:
        if check_id.startswith(kind.prefixes):
            return kind
    return UNKNOWN_KIND


def assess(
    check_id: str,
    severity: str = "",
    evidence: dict[str, Any] | None = None,
    category: str = "",
    source: str = "",
    location: str = "",
) -> Confidence:
    """The confidence of one finding, from what is stored on it. Never raises: evidence written
    by an older scan, or not a dict at all, falls through to the kind's last rule."""
    facts = Facts(str(check_id or ""), severity, evidence, category, source, location)
    words = facts.words()
    for rule in kind_of(facts.check_id).rules:
        try:
            hit = rule.when(facts)
        except (TypeError, ValueError, KeyError, AttributeError):
            hit = False
        if hit:
            return Confidence(rule.level, rule.reason.format_map(words), rule.hint)
    last = UNKNOWN[-1]
    return Confidence(last.level, last.reason, last.hint)


def word(level: int | None) -> str:
    """The level as its word; a row no rule has read yet counts as plausible."""
    return WORDS.get(level or PLAUSIBLE, WORDS[PLAUSIBLE])
