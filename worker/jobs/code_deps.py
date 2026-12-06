"""Dependency findings of the code scan, from OSV-Scanner's report: known holes per package (with
the EPSS attack likelihood, CISA's Vulnrichment notes, Metasploit modules and, for Go, whether
the broken function is called), holes on CISA's known-exploited list (their own finding) and malware
advisories (MAL- ids: their own finding, never an ordinary hole; npm's empty placeholder for a
removed name is not malware and gets an info row). Every vulnerable version of a package shares
one row. rank_by_exposure lowers a dev-only package's hole and raises one
retire.js also saw on the live site. The rows themselves: code_deps_rows.
Uses: core.findings, worker.jobs.code_deps_calls, code_deps_files, code_deps_rows,
security.exploit_data.
Used by: worker.jobs.code_scan.
"""

import json
import os
from collections.abc import Callable
from typing import Any

from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from worker.jobs import code_deps_calls, code_deps_files
from worker.jobs import code_deps_rows as rows
from worker.jobs.code_deps_rows import version_key
from worker.jobs.security.exploit_data import ExploitData, cves_of

MAL_PREFIX = "MAL-"
MAX_NAMED = 20  # import paths kept per finding


def _cvss(score: Any) -> float | None:
    try:
        return float(score)
    except (TypeError, ValueError):
        return None


def _packages(report: dict[str, Any], root: str) -> list[tuple[str, dict[str, Any]]]:
    """(lockfile relative to the repo, package entry) for every package with advisories."""
    out = []
    for result in report.get("results") or []:
        lockfile = os.path.relpath(result["source"]["path"], root).replace(os.sep, "/")
        for pkg in result.get("packages") or []:
            if pkg.get("vulnerabilities"):
                out.append((lockfile, pkg))
    return out


def _pkg_cves(pkg: dict[str, Any]) -> set[str]:
    ids: list[str] = []
    for v in pkg.get("vulnerabilities") or []:
        ids += [v.get("id", ""), *(v.get("aliases") or [])]
    for g in pkg.get("groups") or []:
        ids += [*(g.get("ids") or []), *(g.get("aliases") or [])]
    return cves_of(ids)


def osv_cves(report: dict[str, Any]) -> set[str]:
    """Every CVE id the report names, to look up in the KEV and EPSS data."""
    out: set[str] = set()
    for result in report.get("results") or []:
        for pkg in result.get("packages") or []:
            out |= _pkg_cves(pkg)
    return out


def _fixed(vulns: list[dict[str, Any]]) -> list[str]:
    return sorted(
        {
            e["fixed"]
            for v in vulns
            for a in v.get("affected") or []
            for r in a.get("ranges") or []
            for e in r.get("events") or []
            if e.get("fixed")
        },
        key=version_key,
    )


OWN = "the project's own package"
NOT_STATED = "a version no file states"


def osv_findings(
    report: dict[str, Any],
    repo: str,
    root: str,
    intel: ExploitData | None = None,
    left_out: dict[str, int] | None = None,
) -> list[FindingIn]:
    """One finding per vulnerable package of a lockfile, one more per package with a hole on the
    KEV list, and a malicious-package finding instead of both for a version OSV has a MAL-
    advisory for. A lockfile often holds several versions of one package: they share the row,
    which lists each vulnerable version (a row per version would need the version in the row's
    identity, and every open issue would close and reopen). Two kinds of package are left out
    and counted in left_out: the project's own (a lockfile lists it beside its dependencies; its
    past advisories are not about this code) and one whose reported version no requirements file
    states (code_deps_files)."""
    intel = intel or ExploitData()
    direct_cache: dict[str, tuple[set[str], dict[str, str]] | None] = {}
    own: dict[tuple[str, str], set[str]] = {}
    grouped: dict[tuple[str, str, str], dict[str, dict[str, Any]]] = {}
    for lockfile, pkg in _packages(report, root):
        p = pkg["package"]
        name, version = p["name"], p.get("version", "?")
        eco = str(p.get("ecosystem") or "")
        if (lockfile, eco) not in own:
            own[lockfile, eco] = code_deps_files.own_packages(root, lockfile, eco)
        why = (
            OWN
            if code_deps_files.norm(eco, name) in own[lockfile, eco]
            else ""
            if code_deps_files.stated(root, lockfile, eco, name, version)
            else NOT_STATED
        )
        if why:
            if left_out is not None:
                left_out[why] = left_out.get(why, 0) + 1
            continue
        grouped.setdefault((lockfile, eco, name), {}).setdefault(version, pkg)
    out: list[FindingIn] = []
    for (lockfile, _eco, name), by_version in grouped.items():
        pkgs = sorted(by_version.items(), key=lambda kv: version_key(kv[0]))
        out += _package_findings(repo, root, lockfile, name, pkgs, intel, direct_cache)
    return out


def _package_findings(
    repo: str,
    root: str,
    lockfile: str,
    name: str,
    pkgs: list[tuple[str, dict[str, Any]]],
    intel: ExploitData,
    direct_cache: dict[str, tuple[set[str], dict[str, str]] | None],
) -> list[FindingIn]:
    """The rows of one package in one lockfile, from every vulnerable version of it."""
    eco = pkgs[0][1]["package"].get("ecosystem")
    location = f"{repo}/{lockfile}#{pkgs[0][1]['package'].get('ecosystem', '')}:{name}"

    def start(versions: list[str]) -> dict[str, Any]:
        return rows.base(name, eco, lockfile, versions)

    out: list[FindingIn] = []
    # npm's empty placeholder for a removed name matches a malware advisory that marks every
    # version. It holds no code: one info row says to remove it, and it is not judged further.
    empty = [pkg for version, pkg in pkgs if rows.is_placeholder(eco, version)]
    if empty:
        ids = sorted({str(v.get("id", "")) for pkg in empty for v in pkg["vulnerabilities"]})
        out.append(rows.placeholder(start([rows.NPM_PLACEHOLDER]), location, ids))
        pkgs = [(version, pkg) for version, pkg in pkgs if not rows.is_placeholder(eco, version)]
    bad = [
        (version, v)
        for version, pkg in pkgs
        for v in pkg["vulnerabilities"]
        if str(v.get("id", "")).startswith(MAL_PREFIX)
    ]
    if bad:
        # Malware isn't a hole to patch: updating doesn't help, removing does.
        versions = list(dict.fromkeys(version for version, _ in bad))
        out.append(rows.malicious(start(versions), location, [v for _, v in bad]))
        pkgs = [(version, pkg) for version, pkg in pkgs if version not in versions]
    # Advisories that only say a package is unmaintained are notices, not security holes.
    noted = [
        (version, v)
        for version, pkg in pkgs
        for v in pkg["vulnerabilities"]
        if rows.informational(v)
    ]
    if noted:
        versions = list(dict.fromkeys(version for version, _ in noted))
        out.append(rows.notice(start(versions), location, [v for _, v in noted]))
    holes: list[rows.Hole] = []
    cves: set[str] = set()
    kev_versions: list[str] = []
    kev_cves: set[str] = set()
    kev_fixed: set[str] = set()
    for version, pkg in pkgs:
        vulns = [v for v in pkg["vulnerabilities"] if not rows.informational(v)]
        if not vulns:
            continue
        real = {v["id"] for v in vulns}
        all_groups = pkg.get("groups") or [{"ids": [v["id"]]} for v in pkg["vulnerabilities"]]
        groups = [g for g in all_groups if real & set(g.get("ids") or [])] or all_groups
        scores = [_cvss(g.get("max_severity")) for g in groups]
        top = max((s for s in scores if s is not None), default=None)
        sev = _rated(top)
        fixed = _fixed(vulns)
        own_cves = _pkg_cves({"vulnerabilities": vulns, "groups": groups})
        cves |= own_cves
        on_kev = bool(intel.exploited(own_cves))
        if on_kev:
            kev_versions.append(version)
            kev_cves |= own_cves
            kev_fixed |= set(fixed)
        extra: dict[str, Any] = {}
        risk = intel.risk_evidence(own_cves)
        likely = likely_attacked(risk)
        if risk.get("exploitation") == "active" and sev != Severity.critical:
            # CISA saw this hole used in attacks: rated as the KEV list's holes are.
            sev = Severity.critical
            extra["raised"] = "CISA has seen it used in attacks"
        if _is_indirect(root, lockfile, name, version, eco, direct_cache):
            extra["indirect"] = True
            # A package you did not choose, reached through another: critical only when the hole
            # is on the KEV list or likely to be attacked, else medium at most.
            if sev == Severity.critical and not on_kev and not likely:
                sev = Severity.medium
                extra["capped"] = "indirect dependency, not on the KEV list, low EPSS"
        if eco == "Go":
            # Go's call check (govulncheck inside OSV-Scanner): a hole whose broken function
            # your code never calls is one step lower, unless it is likely to be attacked.
            called = code_deps_calls.call_state(groups, vulns)
            if called:
                extra["call_check"] = called
            if called == code_deps_calls.NOT_CALLED and not on_kev and not likely:
                lower = LOWER.get(sev, sev)
                skipped = code_deps_calls.skipped_groups(groups)
                if skipped:
                    # Advisories govulncheck can't see keep their own rating.
                    floor = _rated(
                        max(
                            (c for g in skipped if (c := _cvss(g.get("max_severity"))) is not None),
                            default=None,
                        )
                    )
                    if ORDER.index(lower) < ORDER.index(floor):
                        lower = floor
                if lower != sev:
                    sev = lower
                    extra["capped"] = code_deps_calls.CAPPED
        named = code_deps_files.advisory_packages(vulns, name) if eco == "Go" else []
        holes.append(
            rows.Hole(
                version=version,
                severity=sev,
                ids=[g["ids"][0] for g in groups],
                top=top,
                fixed=fixed,
                summary=vulns[0].get("summary") or "",
                extra=extra,
                named=named[:MAX_NAMED],
            )
        )
    if not holes:
        return out
    likely_ev = intel.risk_evidence(cves)
    out.append(rows.dependency(start([h.version for h in holes]), location, holes, likely_ev))
    if kev_versions:
        out.append(
            rows.exploited(
                start(kev_versions),
                location,
                intel.exploited(kev_cves),
                sorted(kev_fixed, key=version_key),
                intel.risk_evidence(kev_cves),
            )
        )
    return out


# EPSS is the chance (from FIRST, in the stored threat tables) a hole is attacked in the next 30
# days. 10% is far above the typical score; at or over it a hole keeps critical even when it is
# indirect or dev only. The KEV list is the other exception.
EPSS_HIGH_PERCENT = 10.0


def likely_attacked(ev: dict[str, Any]) -> bool:
    """Whether a hole is likely to be attacked, from a finding's evidence: a high EPSS score,
    attacks CISA has seen, a Metasploit module, or public exploit code for an attack that can
    run automatically. Such a hole is never rated down."""
    return (
        float(ev.get("epss_percent") or 0) >= EPSS_HIGH_PERCENT
        or ev.get("exploitation") == "active"
        or bool(ev.get("metasploit"))
        or (ev.get("exploitation") == "poc" and ev.get("automatable") is True)
    )


def _is_indirect(
    root: str,
    lockfile: str,
    name: str,
    version: str,
    ecosystem: Any,
    cache: dict[str, tuple[set[str], dict[str, str]] | None],
) -> bool:
    """True when this npm package is not named in the package.json next to its lockfile (so it
    comes in through another package), or is named there but this version is another package's
    own nested copy (package-lock.json puts the chosen one at node_modules/<name>). Unknown (no
    package.json, other ecosystem) is False."""
    if ecosystem != "npm":
        return False
    folder = os.path.join(root, os.path.dirname(lockfile))
    pj = os.path.join(folder, "package.json")
    if pj not in cache:
        cache[pj] = None
        try:
            with open(pj, encoding="utf-8") as fh:
                doc = json.load(fh)
            if doc.get("workspaces"):  # a monorepo: direct deps live in the member packages
                raise ValueError("workspaces")
            direct = {
                n
                for k in ("dependencies", "devDependencies", "optionalDependencies")
                for n in (doc.get(k) or {})
            }
            cache[pj] = (direct, _top_versions(os.path.join(folder, "package-lock.json")))
        except (OSError, ValueError, AttributeError):
            pass
    known = cache[pj]
    if known is None:
        return False
    direct, top = known
    if name not in direct:
        return True
    return name in top and top[name] != version


def _top_versions(lock: str) -> dict[str, str]:
    """The version npm installed at node_modules/<name> for each package, from package-lock.json
    (v2 or v3). Empty when there is no such file or it can't be read."""
    try:
        with open(lock, encoding="utf-8") as fh:
            packages = json.load(fh).get("packages") or {}
        return {
            k.removeprefix("node_modules/"): str(v.get("version") or "")
            for k, v in packages.items()
            if k.startswith("node_modules/") and "/node_modules/" not in k and v.get("version")
        }
    except (OSError, ValueError, AttributeError):
        return {}


LOWER = {Severity.critical: Severity.medium, Severity.medium: Severity.info}
ORDER = [Severity.info, Severity.medium, Severity.critical]


def _rated(score: float | None) -> Severity:
    """A package hole's rating from its highest CVSS score (no score: medium)."""
    if score is None:
        return Severity.medium
    return Severity.critical if score >= 7.0 else Severity.medium if score >= 4.0 else Severity.info


HIGHER = {Severity.info: Severity.medium, Severity.medium: Severity.critical}
DEV_ONLY = " Dev only: it's a development dependency, not part of what ships."
ON_LIVE = " Also on the live site: the JavaScript check saw this same version there."


def rank_by_exposure(
    findings: list[FindingIn],
    dev: set[tuple[str, str, str]],
    live: set[tuple[str, str, str]],
    norm: Callable[[str, str], str],
) -> list[FindingIn]:
    """Dependency holes ranked by what ships: one step lower for a dev-only package, one step
    higher when retire.js saw the same library and version on the live site (that wins over the
    dev flag). Keys are (ecosystem, normalised name, version). A row with several versions is
    judged version by version and rated by the worst; it is "dev only" when every version is.
    The KEV finding keeps critical and malware isn't touched; both still get the marker."""
    out = []
    for f in findings:
        ev = f.evidence or {}
        if f.check_id not in ("code.dependency", "code.exploited") or "package" not in ev:
            out.append(f)
            continue
        eco = str(ev.get("ecosystem") or "")
        name = norm(eco, str(ev["package"]))
        marks, sevs, detail = [], [], []
        for d in ev.get("versions") or [{"version": str(ev.get("version") or "")}]:
            key = (eco, name, str(d.get("version") or ""))
            sev = Severity(d.get("severity") or f.severity)
            mark = "on_live_site" if key in live else "dev_only" if key in dev else ""
            if mark == "on_live_site" and f.check_id == "code.dependency":
                sev = HIGHER.get(sev, sev)
            elif mark and f.check_id == "code.dependency" and not likely_attacked(ev):
                sev = LOWER.get(sev, sev)
            marks.append(mark)
            sevs.append(sev)
            rated = {"severity": str(sev)} if "severity" in d else {}
            detail.append({**d, **rated, **({mark: True} if mark else {})})
        if not any(marks):
            out.append(f)
            continue
        summary = f.summary or ""
        extra: dict[str, Any] = {}
        if "on_live_site" in marks:
            extra["on_live_site"] = True
            summary += ON_LIVE
        elif all(marks):
            extra["dev_only"] = True
            summary += DEV_ONLY
        else:
            summary += f" {sum(bool(m) for m in marks)} of its {len(marks)} versions are dev only."
        if "versions" in ev:
            extra["versions"] = detail
        worst = max(sevs, key=lambda s: SEVERITY_RANK[s])
        out.append(
            f.model_copy(
                update={"severity": worst, "summary": summary.strip(), "evidence": {**ev, **extra}}
            )
        )
    return out


def exploited_passed(intel: ExploitData, found: list[FindingIn]) -> list[FindingIn]:
    """A passing item for "nothing on the KEV list", only when the list was there to check (a
    missing list proves nothing, so it never shows as passed) and OSV-Scanner ran."""
    if not intel.has_kev or any(f.check_id == "code.exploited" for f in found):
        return []
    return [
        FindingIn(
            check_id="code.exploited",
            category=Category.code,
            severity=Severity.ok,
            title="No dependencies with holes attackers are known to be using (CISA KEV)",
        )
    ]
