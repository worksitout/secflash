"""JS checks on the files the page visit collected: leaked keys (gitleaks rules) and
outdated libraries with known holes (retire.js signatures), with their EPSS attack likelihood and
an extra finding when CISA lists one of their holes as exploited.
Runs right after page_visit in the same scan. Reads files from the worker's JS cache.
Its list of libraries feeds the inventory for threat matching.
Uses: worker.jobs.security (gitleaks, retire, tokens, exploit_data, vulnrichment),
worker.jobs.code_deps_rows, worker.jobs.threats.inventory, app.services.check_results.
worker.jobs.visit_block (a visit the site's firewall blocked ends as couldn't check).
Used by: worker.jobs.
"""

from typing import Any

from app.services.check_results import block_of, latest_result
from core.findings import Category, FindingIn, Severity
from worker.jobs.base import JobContext, JobSkipped
from worker.jobs.code_deps_rows import risk_text
from worker.jobs.js_cache import js_cache_dir
from worker.jobs.save import save
from worker.jobs.security import exploit_data, vulnrichment
from worker.jobs.security.exploit_data import ExploitData, cves_of
from worker.jobs.security.gitleaks import scan_text
from worker.jobs.security.retire import detect, vulnerabilities
from worker.jobs.security.tokens import JWT_LABELS
from worker.jobs.threats import inventory
from worker.jobs.visit_block import save_blocked

SOURCE = "js_checks"
EXPLOITED = "libs.exploited."
TIER_SEV = {"high": Severity.critical, "medium": Severity.medium, "suspicious": Severity.info}
SEV = {
    "critical": Severity.critical,
    "high": Severity.critical,
    "medium": Severity.medium,
    "low": Severity.info,
}


def key_finding(url: str, hit: dict[str, Any]) -> FindingIn:
    jwt = hit.get("jwt")
    if jwt:
        return jwt_finding(url, hit, jwt)
    if hit["public"]:
        return FindingIn(
            check_id=f"keys.{hit['rule']}",
            category=Category.security,
            severity=Severity.info,
            title=f"{hit['public']} in JS (public by design)",
            location=f"{url}#{hit['rule']}:{hit['masked']}",
            summary="This kind of key is meant to be in the browser. Check that it is "
            "restricted (allowed apps, allowed APIs) so others can't use it on your bill.",
            evidence={"file": url, "line": hit["line"], "key": hit["masked"]},
            fix="Set referrer/app restrictions and API restrictions on the key in its console.",
        )
    sev = Severity.medium if hit["test_key"] else Severity.critical
    return FindingIn(
        check_id=f"keys.{hit['rule']}",
        category=Category.security,
        severity=sev,
        title=f"Secret key in public JS: {hit['description'] or hit['rule']}",
        location=f"{url}#{hit['rule']}:{hit['masked']}",
        summary="Anyone who opens the app can read this key and use it."
        + (
            " The sk_live_/sk_test_ prefix is shared by Stripe and other payment providers."
            if hit["rule"] == "stripe-access-token"
            else ""
        ),
        evidence={"file": url, "line": hit["line"], "key": hit["masked"], "rule": hit["rule"]},
        fix="Revoke the key now, issue a new one, and keep it on the server only.",
    )


def jwt_finding(url: str, hit: dict[str, Any], jwt: dict[str, Any]) -> FindingIn:
    """A JWT judged by its decoded payload: a Supabase anon key is public by design, a
    service_role key or an admin token is critical, an expired plain login token is info."""
    label = JWT_LABELS[jwt["kind"]]
    ev = {
        "file": url,
        "line": hit["line"],
        "key": hit["masked"],
        "rule": "jwt",
        "kind": jwt["kind"],
        "claims": jwt["claims"],
    }
    if jwt["public"]:
        return FindingIn(
            check_id="keys.supabase-anon",
            category=Category.security,
            severity=Severity.info,
            title=f"{label} in JS (public by design)",
            location=f"{url}#jwt:{hit['masked']}",
            summary="The Supabase anon key is meant to be in the browser. It is only safe if Row "
            "Level Security is on for every table.",
            evidence=ev,
            fix="Turn on Row Level Security for every table and write policies for each.",
        )
    return FindingIn(
        check_id=f"keys.jwt.{jwt['kind']}",
        category=Category.security,
        severity=TIER_SEV[jwt["tier"]],
        title=f"Token in public JS: {label}",
        location=f"{url}#jwt:{hit['masked']}",
        summary="Its payload was decoded (never used) to judge it: "
        + (
            "it skips every database security rule."
            if jwt["kind"] == "supabase_service_role"
            else "anyone who opens the app can read and replay it."
        ),
        evidence=ev,
        fix="Rotate it now and keep it on the server only. Browsers should get short-lived "
        "tokens after login, in an HttpOnly cookie.",
    )


def library_findings(
    url: str,
    name: str,
    version: str,
    vulns: list[dict[str, Any]],
    intel: ExploitData | None = None,
) -> list[FindingIn]:
    """The outdated-library finding (with the EPSS attack likelihood of its CVEs, CISA's notes
    and Metasploit's list) and, when one of its CVEs is on CISA's known-exploited list, a second
    finding for that."""
    intel = intel or ExploitData()
    worst = max(
        (SEV.get(v["severity"], Severity.medium) for v in vulns),
        key=lambda s: ["ok", "info", "medium", "critical"].index(s.value),
    )
    cves = sorted({c for v in vulns for c in v["cve"]})
    fixed_in = max((v["below"] for v in vulns if v.get("below")), default="", key=len)
    fix = f"Update {name}" + (f" to {fixed_in} or later" if fixed_in else "") + "."
    likely = intel.risk_evidence(cves)
    risk = risk_text(likely)
    if likely.get("exploitation") == "active":
        worst = Severity.critical  # CISA has seen it used in attacks
    out = [
        FindingIn(
            check_id=f"libs.{name}",
            category=Category.security,
            severity=worst,
            title=f"Outdated {name} {version} with {len(vulns)} known issues",
            location=url,
            summary="Old library versions have published holes that attackers look for."
            + (f" {risk}" if risk else ""),
            evidence={
                "library": name,
                "version": version,
                "cves": cves[:20],
                "issues": [v["summary"] for v in vulns][:10],
                **likely,
            },
            fix=fix,
        )
    ]
    kev = intel.exploited(cves)
    if kev:
        more = f" and {len(kev) - 1} more" if len(kev) > 1 else ""
        out.append(
            FindingIn(
                check_id=f"libs.exploited.{name}",
                category=Category.security,
                severity=Severity.critical,
                title=f"{name} {version}: attackers are using {kev[0]['cve']}{more}",
                location=url,
                summary=f"CISA lists {kev[0]['cve']}{more} in this library version as exploited "
                "in real attacks.",
                evidence={
                    "library": name,
                    "version": version,
                    "kev_added": kev[0]["added"],
                    "kev_due": min((str(e["due"]) for e in kev if e["due"]), default=None),
                    "kev": kev,
                    **likely,
                },
                fix=fix + " Do it before the CISA due date in the evidence.",
            )
        )
    return out


def run_js_checks(ctx: JobContext) -> None:
    visit = latest_result(ctx.db, ctx.app.id, "page_visit")
    if visit is None:
        raise JobSkipped("no page visit to read JS files from")
    if (block := block_of(visit)) is not None:
        save_blocked(ctx, SOURCE, block)  # the visit saw the firewall's page: nothing to read
        return
    cache = js_cache_dir()
    findings: list[FindingIn] = []
    libs: list[dict[str, Any]] = []
    outdated: list[tuple[str, str, str, list[dict[str, Any]]]] = []
    scanned = 0
    files = visit.data.get("js_files", [])
    # Scripts the visit saw but that aren't scanned now (over the file cap, cache file gone) and
    # pages the visit couldn't load: not seeing a key there proves nothing, so keep their issues.
    saved = {f["url"] for f in files}
    unchecked = {
        s["url"]
        for p in visit.data.get("pages", [])
        for s in p.get("scripts", [])
        if s.get("url") and s["url"] not in saved
    }
    unchecked |= {e.split(": ", 1)[0] for e in visit.data.get("errors", [])}
    for f in files:
        path = cache / f"{f['sha256']}.js"
        if not path.exists():
            unchecked.add(f["url"])
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        scanned += 1
        for hit in scan_text(text):
            findings.append(key_finding(f["url"], hit))
        for name, version in detect(f["url"], text):
            vulns = vulnerabilities(name, version)
            libs.append(
                {"url": f["url"], "library": name, "version": version, "known_issues": len(vulns)}
            )
            if vulns:
                outdated.append((f["url"], name, version, vulns))
    cves = cves_of(c for *_, vulns in outdated for v in vulns for c in v["cve"])
    vulnrichment.fill_for_scan(cves)  # CISA's notes on these CVEs, when not kept yet
    intel = exploit_data.load(cves)
    for url, name, version, vulns in outdated:
        findings += library_findings(url, name, version, vulns, intel)
    if intel.has_kev and not any(f.check_id.startswith(EXPLOITED) for f in findings):
        findings.append(
            FindingIn(
                check_id="libs.exploited.none",
                category=Category.security,
                severity=Severity.ok,
                title="No JavaScript libraries with holes attackers are known to be using",
            )
        )
    data: dict[str, Any] = {
        "files_scanned": scanned,
        "libraries": libs,
        "exploit_data": intel.summary(),
    }
    if not libs:
        # Nothing recognised is not "no library has holes": there was nothing to compare.
        s = "" if scanned == 1 else "s"
        data["limit"] = {
            "label": "Nothing recognised",
            "note": f"Looked at {scanned} JavaScript file{s} and recognised no libraries, so "
            "there was nothing to check for known holes.",
            "progress": f"{scanned} files, 0 libraries",
        }
    save(
        ctx,
        SOURCE,
        findings,
        data,
        unchecked_pages=sorted(unchecked),
        # Without the KEV list, an exploited-library issue can't be shown gone.
        unchecked_checks=() if intel.has_kev else (EXPLOITED,),
    )
    if not unchecked:  # a partial list would close the matches of whatever it couldn't read
        inventory.update_app_frontend(ctx.db, ctx.app, libs)
