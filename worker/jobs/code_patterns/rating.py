"""How serious a pattern finding is when request data was followed to it. Medium is the most a
pattern gets (rules.py); one rises to critical when every one of these holds: request data was
traced to the call (a stored flow from a request source to the sink: Opengrep's data-following
rules, or one of our line rules that followed the value; a request read inside the call itself is a
flow of one line); the call is one where
an outsider takes direct control (SQL text, a shell command, code run from text or an unsafe
loader, a template built from input); and the file is the app's own production code (not a test,
example, fixture, seed, generated, vendored, documentation or helper file: the same judgement as
the confidence rules, so a Weak finding never rises; nor a setup script that creates the whole
database, helpers.setup_script). File paths, outgoing requests, redirects,
page output, NoSQL, XPath, LDAP and the rest stay medium, and so does anything with no flow.
A code scan result keeps RATING in its pattern stats; the first scan after a result without it
(or with an older one) marks the rises it makes as quiet (core.findings.QUIET_RISE): the old issues
are rated anew, they didn't get worse, so nothing alerts and nothing snoozed wakes up. RATING 2
(2026-11-20): flows of one line count, and setup scripts don't rise.
Uses: re, core.findings, core.confidence_facts. Used by: worker.jobs.code_patterns (scan),
worker.jobs.code_scan.
"""

import re
from typing import Any

from core.confidence_facts import place_kind
from core.findings import QUIET_RISE, FindingIn, Severity

CRITICAL_CATEGORIES = frozenset({"sql", "shell", "exec", "template"})
# patterns.stats["path_rating"]: a result without it, or with a lower one, was rated by an older
# rule. 1: the path rule; 2: flows of one line count, setup scripts never rise.
RATING = 2
STAT = "path_rating"
PREFIX = "code.pattern."
_SEED_FOLDER = re.compile(r"(?i)(?:^|/)(?:seeds?|seeders?|seeding)/")
_SEED_NAME = re.compile(r"(?i)(?:^|[._-])seed(?:s|ers?|ing)?(?:[._-]|$)|Seeder\.\w+$")


def traced(evidence: dict[str, Any]) -> bool:
    """A stored flow that starts at a request source and ends at the call."""
    for flow in evidence.get("flows") or []:
        steps = flow.get("steps") if isinstance(flow, dict) else None
        if (
            isinstance(steps, list)
            and len(steps) >= 2
            and all(isinstance(s, dict) for s in steps)
            and steps[0].get("kind") == "source"
            and steps[-1].get("kind") == "sink"
        ):
            return True
    return False


def seed_file(path: str) -> bool:
    """A file that fills a database with starting data (db/seeds.rb, prisma/seed.ts)."""
    name = path.rsplit("/", 1)[-1]
    return bool(_SEED_FOLDER.search(path) or _SEED_NAME.search(name))


def production(evidence: dict[str, Any]) -> bool:
    """The finding's file is the app's own code that ships."""
    file = str(evidence.get("file") or "").replace("\\", "/")
    return (
        bool(file)
        and not place_kind(file)
        and not seed_file(file)
        and not evidence.get("helper_folder")
        and not evidence.get("setup_script")
    )


def reaches_control(evidence: dict[str, Any]) -> bool:
    """Request data traced, in production code, to a call an outsider takes control of."""
    return (
        evidence.get("category") in CRITICAL_CATEGORIES
        and traced(evidence)
        and production(evidence)
    )


def rate(findings: list[FindingIn]) -> int:
    """Raise each medium finding that reaches_control to critical; how many rose."""
    raised = 0
    for f in findings:
        if f.severity == Severity.medium and reaches_control(f.evidence):
            f.severity = Severity.critical
            raised += 1
    return raised


def settle(findings: list[FindingIn]) -> int:
    """Once helper code is marked (helpers.py): a raised finding there goes back to medium. How
    many stay critical."""
    kept = 0
    for f in findings:
        if f.severity == Severity.critical:
            if reaches_control(f.evidence):
                kept += 1
            else:
                f.severity = Severity.medium
    return kept


def first_rating(previous: dict[str, Any] | None) -> bool:
    """Whether a code scan rates by path for the first time: the app's previous code scan
    result (its data) exists and was rated before this rule. No previous result is an app's
    first scan, which alerts for nothing anyway."""
    if not isinstance(previous, dict):
        return False
    patterns = previous.get("patterns")
    return not (isinstance(patterns, dict) and patterns.get(STAT) == RATING)


def mark_quiet(findings: list[FindingIn]) -> int:
    """Mark every critical pattern finding as a quiet rise (none was critical before the rule);
    how many."""
    marked = 0
    for f in findings:
        if f.check_id.startswith(PREFIX) and f.severity == Severity.critical:
            f.evidence = {**f.evidence, QUIET_RISE: True}
            marked += 1
    return marked
