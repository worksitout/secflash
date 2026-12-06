"""The finding rows of the dependency scan, one per package and kind (holes, KEV, malware,
notice, npm's placeholder), built from the versions of that package a lockfile holds. One version
gives the row it always gave; several give one row that lists every vulnerable version with its
own holes. A hole's summary also says what CISA's notes, Metasploit's list and Go's call check
found.
Uses: core.findings. Used by: worker.jobs.code_deps, worker.jobs.threats.match (is_placeholder).
"""

import re
from dataclasses import dataclass, field
from typing import Any

from core.findings import SEVERITY_RANK, Category, FindingIn, Severity

# The version npm publishes under a name it took down (malware, a squatted name): an empty
# package that only holds the name. A malware advisory that marks every version covers it too.
NPM_PLACEHOLDER = "0.0.1-security"


def is_placeholder(ecosystem: Any, version: str) -> bool:
    """Whether this is npm's own empty placeholder for a removed package, not the package."""
    return ecosystem == "npm" and version == NPM_PLACEHOLDER


def version_key(v: str) -> tuple[Any, ...]:
    """Sort key for a version. Each part is (0, number) or (1, text), so a part that is a number
    in one version and text in another ("5.1" beside "5.1rc1", "4.2.b1") still compares."""
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-+]", v))


@dataclass
class Hole:
    """One vulnerable version of a package, already rated."""

    version: str
    severity: Severity
    ids: list[str]
    top: float | None  # highest CVSS
    fixed: list[str]
    summary: str
    extra: dict[str, Any] = field(default_factory=dict)  # indirect, capped, raised, call_check
    named: list[str] = field(default_factory=list)  # Go: the packages the advisories name


def base(name: str, ecosystem: Any, lockfile: str, versions: list[str]) -> dict[str, Any]:
    """The evidence every package row starts with. `version` is the one version, or all of them
    in one text; the per-version detail of a row with several is in `versions`."""
    out = {
        "package": name,
        "version": ", ".join(versions),
        "ecosystem": ecosystem,
        "lockfile": lockfile,
    }
    if len(versions) > 1:
        out["versions"] = [{"version": v} for v in versions]
    return out


def versions_of(evidence: dict[str, Any]) -> list[str]:
    """The versions a package row is about: the readers that look a version up use this."""
    listed = [str(v.get("version") or "") for v in evidence.get("versions") or []]
    return listed or [str(evidence.get("version") or "")]


def rated_at_most(evidence: dict[str, Any], sev: Severity) -> dict[str, Any]:
    """The `versions` of a row whose rating was lowered to `sev`, none rated above the row. Empty
    for a row about one version."""
    listed = evidence.get("versions") or []
    if not any("severity" in v for v in listed):
        return {}
    low = SEVERITY_RANK[sev]
    return {
        "versions": [
            {**v, "severity": str(sev)} if SEVERITY_RANK[Severity(v["severity"])] > low else v
            for v in listed
        ]
    }


def informational(v: dict[str, Any]) -> str:
    """The kind of notice, or "" for a real hole. OSV marks RUSTSEC notices (unmaintained,
    unsound, notice) with `informational` in database_specific, on the advisory or (as RUSTSEC
    does today) on each affected entry. They are not exploitable holes."""
    specs = [v.get("database_specific")]
    affected = v.get("affected")
    specs += [a.get("database_specific") for a in affected or [] if isinstance(a, dict)]
    for spec in specs:
        if isinstance(spec, dict) and spec.get("informational"):
            return str(spec["informational"]).lower()
    return ""


def _links(ids: list[str]) -> list[str]:
    return [f"https://osv.dev/vulnerability/{i}" for i in ids]


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def update_fix(name: str, fixed: list[str]) -> str:
    if fixed:
        return f"Update {name} to {fixed[-1]} or later, then rebuild the lockfile."
    return f"No fixed version yet: check the advisories and whether {name} can be replaced."


def _update_each(name: str, holes: list[Hole]) -> str:
    """The fix for several versions: each copy has its own version to reach."""
    steps = [f"{h.version} to {h.fixed[-1]} or later" for h in holes if h.fixed]
    if not steps:
        return update_fix(name, [])
    rest = len(holes) - len(steps)
    more = f" {rest} of the versions have no fixed version yet." if rest else ""
    return (
        f"The lockfile holds {len(holes)} vulnerable versions of {name}. Update each: "
        + "; ".join(steps)
        + f". Then rebuild the lockfile.{more}"
    )


TOOL_TEXT = "Metasploit, a free attack tool, has a ready-made module for {cve}."


def risk_text(ev: dict[str, Any]) -> str:
    """Sentences for a hole's summary from CISA's notes and Metasploit's list (the keys
    ExploitData.attack_evidence adds); "" when they say nothing."""
    out = []
    cve = ev.get("exploitation_cve")
    if ev.get("exploitation") == "active":
        out.append(f"CISA has seen {cve} used in attacks.")
    elif ev.get("exploitation") == "poc":
        out.append(f"Code to attack {cve} is public (CISA).")
    if ev.get("metasploit"):
        out.append(TOOL_TEXT.format(cve=ev["metasploit_cve"]))
    if ev.get("automatable") and out:
        out.append("The attack can run on its own, against many sites at once.")
    if ev.get("technical_impact") == "total":
        out.append("If attacked, the attacker gets full control of the affected software.")
    return " ".join(out)


def call_text(holes: list[Hole]) -> str:
    """The Go call check's sentence, for a row whose every version got an answer."""
    said = [h.extra.get("call_check") for h in holes]
    if not said or None in said:
        return ""
    if all(s == "not_called" for s in said):
        return "Go's call check found no path from your code to the broken function."
    return "Go's call check found your code calls the broken function."


def dependency(
    start: dict[str, Any], location: str, holes: list[Hole], likely: dict[str, Any]
) -> FindingIn:
    """The "known holes" row of one package. `holes` is sorted by version and not empty. The
    row is rated by its worst version."""
    name = start["package"]
    worst = max(holes, key=lambda h: (SEVERITY_RANK[h.severity], h.top or 0.0))
    ids = _unique([i for h in holes for i in h.ids])
    fixed = sorted({f for h in holes for f in h.fixed}, key=version_key)
    extra: dict[str, Any] = {}
    if all(h.extra.get("indirect") for h in holes):
        extra["indirect"] = True
    for key in ("capped", "raised"):
        if worst.extra.get(key):
            extra[key] = worst.extra[key]
    checks = {h.extra.get("call_check") for h in holes}
    if len(checks) == 1 and None not in checks:
        extra["call_check"] = checks.pop()
    named = _unique([n for h in holes for n in h.named])
    if named:
        extra["advisory_packages"] = named
    n = len(ids)
    title = f"{name} {start['version']} has {n} known security hole{'s' if n != 1 else ''}"
    several: dict[str, Any] = {}
    if len(holes) > 1:
        title = (
            f"{name} has {n} known security hole{'s' if n != 1 else ''} in {len(holes)} versions"
        )
        several["versions"] = [
            {
                "version": h.version,
                "severity": str(h.severity),
                "ids": h.ids,
                "highest_cvss": h.top,
                "fixed_in": h.fixed,
                **h.extra,
            }
            for h in holes
        ]
    return FindingIn(
        check_id="code.dependency",
        category=Category.code,
        severity=worst.severity,
        title=title,
        location=location,
        summary=" ".join(
            t
            for t in (
                worst.summary or "A published vulnerability affects it.",
                risk_text(likely),
                call_text(holes),
            )
            if t
        ),
        evidence={
            **start,
            **several,
            "ids": ids,
            "highest_cvss": max((h.top for h in holes if h.top is not None), default=None),
            "fixed_in": fixed,
            **likely,
            **extra,
            "links": _links(ids),
        },
        fix=update_fix(name, fixed) if len(holes) == 1 else _update_each(name, holes),
    )


def malicious(start: dict[str, Any], location: str, mal: list[dict[str, Any]]) -> FindingIn:
    name, version = start["package"], start["version"]
    ids = sorted({v["id"] for v in mal})
    several = "versions" in start
    return FindingIn(
        check_id="code.malicious",
        category=Category.code,
        severity=Severity.critical,
        title=(
            f"{name} {version} are known malicious package versions"
            if several
            else f"{name} {version} is a known malicious package"
        ),
        location=location,
        summary=mal[0].get("summary")
        or "This package version was published to attack the people who install it.",
        evidence={**start, "ids": ids, "links": _links(ids)},
        fix=(
            f"Remove {name} from the project and the lockfile. Then rotate every secret the "
            "machines that installed it could read (CI and deploy keys, cloud tokens, .env "
            "files), and check the lockfile history for when it came in."
        ),
    )


def placeholder(start: dict[str, Any], location: str, ids: list[str]) -> FindingIn:
    """npm's empty placeholder in the lockfile: nothing runs, but nothing is gained either."""
    name = start["package"]
    return FindingIn(
        check_id="code.dependency",
        category=Category.code,
        severity=Severity.info,
        title=f"{name} is an empty placeholder npm put in place of a removed package",
        location=f"{location}~placeholder",
        summary=(
            f"npm removed the package that had this name and published an empty one, version "
            f"{NPM_PLACEHOLDER}, in its place. It holds no code, so it is not malware, and "
            "nothing in the app can be using it."
        ),
        evidence={**start, "ids": ids, "notice": ["placeholder"], "links": _links(ids)},
        fix=f"Remove {name} from the project's dependencies, then rebuild the lockfile.",
    )


def exploited(
    start: dict[str, Any],
    location: str,
    kev: list[dict[str, Any]],
    fixed: list[str],
    ev: dict[str, Any],
) -> FindingIn:
    name, version = start["package"], start["version"]
    first = kev[0]["cve"]
    more = f" and {len(kev) - 1} more" if len(kev) > 1 else ""
    return FindingIn(
        check_id="code.exploited",
        category=Category.code,
        severity=Severity.critical,
        title=f"{name} {version}: attackers are using {first}{more}",
        location=location,
        summary=(
            f"CISA lists {first}{more} as exploited in real attacks. "
            + (kev[0]["name"] + ". " if kev[0]["name"] else "")
            + (TOOL_TEXT.format(cve=ev["metasploit_cve"]) if ev.get("metasploit") else "")
        ).strip(),
        evidence={
            **start,
            "kev_added": kev[0]["added"],
            "kev_due": min((str(e["due"]) for e in kev if e["due"]), default=None),
            "kev": kev,
            "fixed_in": fixed,
            **ev,
        },
        fix=update_fix(name, fixed)
        + " Do it before the CISA due date in the evidence (the deadline US agencies get).",
    )


def notice(start: dict[str, Any], location: str, notices: list[dict[str, Any]]) -> FindingIn:
    name, version = start["package"], start["version"]
    kinds = sorted({informational(v) for v in notices})
    ids = sorted({v["id"] for v in notices})
    gone = kinds == ["unmaintained"]
    return FindingIn(
        check_id="code.dependency",
        category=Category.code,
        severity=Severity.info,
        title=(
            f"{name} {version} is no longer maintained"
            if gone
            else f"{name} {version} has an advisory notice ({', '.join(kinds)})"
        ),
        location=f"{location}~notice",
        summary=notices[0].get("summary")
        or "The maintainers or the advisory database say this package is no longer kept up.",
        evidence={**start, "ids": ids, "notice": kinds, "links": _links(ids)},
        fix=f"No security hole is known. Plan to replace {name} with a maintained alternative.",
    )
