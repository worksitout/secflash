"""The safe-install rules (owner-approved defaults, 2026-11-24): from a package's facts and its
check_package answer, Allow, Ask or Block, with one short plain reason per warning.
Block: malicious (an OSV MAL- record, an older GitHub advisory that calls the package malware,
the install's threat list, or npm's placeholder for a package it removed);
a name the registry doesn't know; a look-alike of a popular name that is also new or barely used.
Ask: a look-alike; first published under NEW_PACKAGE_DAYS ago; this version under
NEW_VERSION_DAYS old; barely used; known holes (with the lowest fixing version); install scripts,
but only next to another warning. "Barely used" on npm is weekly downloads; PyPI publishes no
download numbers, so there it is a short history: few releases and a young first release.
A fact the registry didn't give never blocks: the reason says what wasn't checked.
Uses: worker.jobs.installs.facts (Facts). Used by: app.mcptools.install_checks,
scripts/install_measure.py, tests/test_install_checks.py.
"""

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from worker.jobs.installs.facts import Facts

ALLOW, ASK, BLOCK = "allow", "ask", "block"
_ORDER = {ALLOW: 0, ASK: 1, BLOCK: 2}
NEW_PACKAGE_DAYS = 7
NEW_VERSION_DAYS = 3
# A popular package that ships daily (boto3, the cloud SDKs) would ask on nearly every install at
# 3 days; a hijacked version of a popular package is usually found and pulled within hours, so
# for those the window is the first day.
NEW_VERSION_DAYS_POPULAR = 1
LOOKALIKE_NEW_DAYS = 30
# npm, downloads last week. Registry mirrors and scanners fetch every new package, so even an
# unused name shows some downloads: LOW_WEEKLY asks, and a look-alike under LOOKALIKE_LOW_WEEKLY
# is blocked. A name this used isn't treated as a look-alike at all.
LOW_WEEKLY = 100
LOOKALIKE_LOW_WEEKLY = 1_000
POPULAR_WEEKLY = 50_000
# A name near a popular one that has been around this long with this many releases is a package
# of its own (registries take typo copies down within days or weeks); measured on PyPI names
# ranked about 9,000th, where old packages such as pyopencl sit one letter from a popular name.
ESTABLISHED_DAYS = 365
ESTABLISHED_RELEASES = 5
# PyPI, in place of downloads.
FEW_RELEASES = 2
YOUNG_DAYS = 90
# Malware advisories from before OSV's MAL- records (GitHub's 2017 to 2021 npm ones) are plain
# advisories whose summary says so: "opencv.js is malware", "Malicious Package in x".
_MALWARE = re.compile(
    r"^\S+ (is|was|contains) malware\b|^malicious (package|code|version) in \S+$"
    r"|^embedded malicious code in \S+$",
    re.I,
)


@dataclass(frozen=True)
class Reason:
    code: str
    verdict: str  # what this warning alone asks for; allow for a note
    text: str

    def public(self) -> dict[str, str]:
        return {"code": self.code, "verdict": self.verdict, "text": self.text}


def worst(verdicts: list[str]) -> str:
    return max(verdicts, key=_ORDER.__getitem__, default=ALLOW)


def _ago(days: int) -> str:
    return "today" if days == 0 else "1 day ago" if days == 1 else f"{days} days ago"


def _days(now: datetime, d: datetime | None) -> int | None:
    return max(0, (now - d).days) if d else None


def _barely_used(f: Facts, now: datetime, lookalike: bool) -> str:
    """Why the package counts as barely used, or "". For a look-alike the bar is higher: more
    downloads on npm, and on PyPI a short history within ESTABLISHED_DAYS."""
    if f.registry == "npm" and f.weekly_downloads is not None:
        limit = LOOKALIKE_LOW_WEEKLY if lookalike else LOW_WEEKLY
        return f"{f.weekly_downloads:,} downloads last week" if f.weekly_downloads < limit else ""
    age = _days(now, f.first_published)
    young = age is None or age < (ESTABLISHED_DAYS if lookalike else YOUNG_DAYS)
    if f.registry == "PyPI" and f.releases is not None and f.releases <= FEW_RELEASES and young:
        n = f.releases
        first = f", the first {_ago(age)}" if age is not None else ""
        return f"{n} release{'s' if n != 1 else ''}{first}"
    return ""


def _malware(advisory: dict[str, Any]) -> bool:
    return bool(advisory.get("malicious")) or bool(
        _MALWARE.search(str(advisory.get("summary") or ""))
    )


def decide(f: Facts, answer: dict[str, Any], now: datetime) -> tuple[str, list[Reason]]:
    """(verdict, reasons) for one package. answer: check_package's answer for it (may be empty
    when OSV couldn't be asked)."""
    out: list[Reason] = []
    name, registry = f.name, f.registry
    bad = [a for a in answer.get("advisories") or [] if _malware(a)]
    malicious = bool(answer.get("malicious") or bad)
    if malicious:
        refs = ", ".join(answer.get("on_threat_list") or []) or next((a["id"] for a in bad), "")
        out.append(
            Reason(
                "malicious",
                BLOCK,
                f"{name} is a known malicious package" + (f" ({refs})." if refs else "."),
            )
        )
    if f.removed_as_malicious:
        out.append(
            Reason(
                "removed",
                BLOCK,
                f"npm removed {name} for security reasons; only a "
                "placeholder is left. Find the package you meant.",
            )
        )
    if f.exists is False and not malicious:
        out.append(
            Reason(
                "missing",
                BLOCK,
                f"This package does not exist on {registry}; the name "
                "looks made up. Do not try other spellings; find the real package name.",
            )
        )
    if f.exists:
        out += _exists_rules(f, answer, now)
    elif f.exists is None and f.problem:
        out.append(Reason("not_checked", ALLOW, f"{f.problem} The name wasn't checked."))
    if answer.get("osv_problem"):
        out.append(Reason("holes_not_checked", ALLOW, str(answer["osv_problem"])))
    warned = [r for r in out if r.verdict != ALLOW]
    if warned and f.install_scripts:
        out.append(
            Reason(
                "install_scripts",
                ASK,
                "It runs code when installed (" + ", ".join(f.install_scripts) + ").",
            )
        )
    return worst([r.verdict for r in out]), out


def _exists_rules(f: Facts, answer: dict[str, Any], now: datetime) -> list[Reason]:
    out: list[Reason] = []
    name = f.name
    age = _days(now, f.first_published)
    used = f.weekly_downloads is not None and f.weekly_downloads >= POPULAR_WEEKLY
    established = (
        age is not None and age >= ESTABLISHED_DAYS and (f.releases or 0) >= ESTABLISHED_RELEASES
    )
    used = used or established
    if f.lookalike_of and not f.popular and not used:
        new = age is not None and age < LOOKALIKE_NEW_DAYS
        barely = _barely_used(f, now, lookalike=True)
        if new or barely:
            why = f"first published {_ago(age)}" if new and age is not None else barely
            out.append(
                Reason(
                    "lookalike_new",
                    BLOCK,
                    f"{name} looks like the popular "
                    f"{f.lookalike_of} and is new or barely used ({why}). Check the "
                    "name: it may be a typo or a copy.",
                )
            )
        else:
            out.append(
                Reason(
                    "lookalike",
                    ASK,
                    f"{name} looks like the popular "
                    f"{f.lookalike_of}. Make sure this is the one you meant.",
                )
            )
    if age is not None and age < NEW_PACKAGE_DAYS:
        out.append(Reason("new_package", ASK, f"{name} was first published {_ago(age)}."))
    v_age = _days(now, f.version_published)
    window = NEW_VERSION_DAYS_POPULAR if f.popular else NEW_VERSION_DAYS
    if v_age is not None and v_age < window and f.first_published != f.version_published:
        out.append(
            Reason(
                "new_version",
                ASK,
                f"Version {f.version} was published {_ago(v_age)}. "
                "Waiting a few days, or the version before it, is safer.",
            )
        )
    if not f.popular and not any(r.code == "lookalike_new" for r in out):
        barely = _barely_used(f, now, lookalike=False)
        if barely:
            out.append(Reason("low_use", ASK, f"{name} is barely used ({barely})."))
    if f.version_given and f.version_exists is False:
        out.append(Reason("version_missing", ALLOW, f"Version {f.version} isn't on {f.registry}."))
    holes = [a for a in answer.get("advisories") or [] if not _malware(a)]
    if holes:
        lowest = answer.get("lowest_fixing_version")
        n = len(holes)
        fix = (
            f" {lowest} fixes {'it' if n == 1 else 'them'}."
            if lowest
            else " No fixed version is listed."
        )
        out.append(
            Reason(
                "holes",
                ASK,
                f"Version {answer.get('version') or f.version} has {n} "
                f"known hole{'s' if n != 1 else ''}.{fix}",
            )
        )
    return out
