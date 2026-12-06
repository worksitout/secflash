"""Catalogue of check kinds: label, whether it is heavy, whether a full scan runs it, whether
it is attack-style (sends real attacks or heavy traffic), whether it must run last in a scan, and
which ZAP findings need a full run.

The api uses it to queue jobs; the worker maps each kind to its handler. code_kinds() are the
checks a repo-only app (no website) can run.
Uses: nothing. Used by: app.services.scans, worker.jobs, worker.main, app.routes.scans,
app.mcp_server.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckKind:
    kind: str
    label: str
    # Which v3 group this check belongs to: "site", "code", "server" or "accounts".
    group: str = "site"
    heavy: bool = False
    in_full_scan: bool = True
    # Attack-style: sends real attacks (ZAP active) or heavy traffic (load test). The dashboard
    # warns before running them; over MCP they start only through the danger-zone tool of a token
    # an admin gave that permission, and app.services.scans refuses them for
    # every automatic trigger.
    attack: bool = False
    # Runs only after every other job of its scan, follow-ups included (worker.queue.claim): heavy
    # traffic can get the scanner's IP blocked, and nothing should run against a block page.
    last: bool = False


_ALL: list[CheckKind] = [
    CheckKind("headers", "Security headers"),
    CheckKind("tls", "Certificate and domain expiry"),
    CheckKind("email_dns", "Email domain (SPF, DKIM, DMARC)"),
    CheckKind("speed", "Speed (PageSpeed Insights and CrUX)"),
    CheckKind("page_visit", "Page visit (scripts, cookies, mixed content)", heavy=True),
    CheckKind("exposed", "Exposed files (own list and Nuclei)"),
    # Skips (not fails) for apps without a GitHub repo. Also reads an uploaded repo zip.
    CheckKind("code_scan", "Code (GitHub repo)", group="code", heavy=True),
    # Reads a mobile build file the owner uploaded (an APK or IPA): unpacked and read, never
    # run. Heavy, so it never unpacks next to Chromium or ZAP. Starts only with an upload.
    CheckKind("build_check", "Mobile build file", group="code", heavy=True, in_full_scan=False),
    # ZAP baseline looks only (spider + passive). Not in the default full scan; it's slow.
    CheckKind("zap_baseline", "Deep scan (ZAP baseline)", heavy=True, in_full_scan=False),
    # Attack-style: sends real attacks / heavy traffic, never in a plain full scan.
    CheckKind(
        "zap_full",
        "Deep scan (ZAP full, attack mode)",
        heavy=True,
        in_full_scan=False,
        attack=True,
    ),
    CheckKind(
        "load_test", "Load test (Locust)", heavy=True, in_full_scan=False, attack=True, last=True
    ),
    # Queued by page_visit when it finishes; a re-check runs the visit again.
    CheckKind("js_checks", "Keys and outdated libraries in JS", in_full_scan=False),
    # v3 Group 1 (site) additions — opt-in, not in the default full scan.
    CheckKind(
        "attack_surface", "Attack surface (subdomains, ports)", heavy=True, in_full_scan=False
    ),
    CheckKind("lookalike", "Lookalike domains", in_full_scan=False),
    # RE exposure: what a reverse engineer gets from the app. re_static is queued by page_visit,
    # like js_checks.
    CheckKind("re_static", "RE exposure: what the JavaScript gives away", in_full_scan=False),
    CheckKind("re_probe", "RE exposure: API docs, debug pages, errors, rate limits"),
    CheckKind("waf_present", "Web firewall in front?", in_full_scan=False),
    # Look-only checks (2026-10-30): a few plain GET/OPTIONS requests or DNS lookups each.
    CheckKind("cors", "CORS (which other sites may read your answers)"),
    CheckKind("dns_hygiene", "DNS hygiene (CAA, DNSSEC, MTA-STS policy, TLS-RPT)"),
    CheckKind("admin_panels", "Admin panels open to the internet"),
    # Attack-style: Schemathesis fuzzes every operation, mutating state via POST/PUT/DELETE, so
    # it carries the dashboard warning and, like ZAP full / load test, starts over MCP only
    # through the danger-zone tool.
    CheckKind(
        "api_test", "API testing (Schemathesis)", heavy=True, in_full_scan=False, attack=True
    ),
    # Attack-style: Nuclei's `kev` templates send real exploit requests for holes CISA lists as
    # used by attackers. Tag approved 2026-11-07 for this manual path only (infra/nuclei/README.md).
    CheckKind(
        "kev_check",
        "Known-exploited holes (Nuclei)",
        heavy=True,
        in_full_scan=False,
        attack=True,
    ),
    # The logged-in visit with the app's two test accounts (GET only, deny-list on). A full
    # report adds it by itself once both accounts are set (app.services.scans); never over MCP.
    CheckKind(
        "access_check",
        "Logged-in visit (can one account read another's data?)",
        heavy=True,
        in_full_scan=False,
    ),
]

CHECKS: dict[str, CheckKind] = {c.kind: c for c in _ALL}


# Re-checking a finding from these sources runs another check that feeds them.
RECHECK_VIA = {"js_checks": "page_visit", "re_static": "page_visit"}

# Checks that read the page visit's results. When a scan also runs page_visit, the visit queues
# them when it finishes (js_checks and re_static always; the others only when picked), so they
# never run before it or twice.
AFTER_VISIT = {"js_checks", "re_static", "re_probe", "cors"}

# Checks that sign in with the app's test accounts: looking only, but started from the dashboard
# or a schedule, never over MCP: signing in as a real account stays a person's decision.
DASHBOARD_ONLY = {"access_check"}

# Checks that read an uploaded file, which is deleted when its scan ends: they start only when
# a file is uploaded in the dashboard (app.services.uploads), never by name, never over MCP.
UPLOAD_ONLY = {"build_check"}

# What can start an attack-style check: a person in the dashboard, from New report ("first" is a
# person's first report) or Retry (also "manual"). Schedules, MCP, commits and deploys never can.
PERSON_TRIGGERS = ("manual", "first", "recheck")
# Re-check buttons have no warning, so these go back through New report, which has it.
NO_RECHECK = {"kev_check"}


def full_scan_kinds() -> list[str]:
    return [c.kind for c in CHECKS.values() if c.in_full_scan]


def code_kinds() -> set[str]:
    """Checks that read only code (the GitHub repo or an uploaded file), never a website: all
    a repo-only app can run."""
    return {c.kind for c in CHECKS.values() if c.group == "code"}


COMMIT_CODE_LABEL = "Code scan after a commit"


def is_commit_code_scan(trigger: str, kinds: object) -> bool:
    """A report a new commit started that ran only the code scan: one group, by design."""
    picked = set(kinds) if isinstance(kinds, list | tuple | set) else set()
    return trigger == "commit" and bool(picked) and picked <= code_kinds()


def attack_kinds() -> set[str]:
    """Attack-style checks (real attacks / heavy traffic). Over MCP: the danger-zone tool only."""
    return {c.kind for c in CHECKS.values() if c.attack}


def zap_needs_active(evidence: dict[str, object] | None) -> bool:
    """Whether a ZAP finding can only be seen by an active (full) run. The worker tags each ZAP
    finding "passive" or "active" (scan_type); older findings without the tag fall back to the
    mode that last saw them. A baseline run may only close, and re-check, the passive ones."""
    ev = evidence or {}
    scan_type = ev.get("scan_type")
    if scan_type is not None:
        return scan_type != "passive"
    return ev.get("mode") == "full"


def last_kinds() -> set[str]:
    """Checks that wait until every other job of their scan has finished."""
    return {c.kind for c in CHECKS.values() if c.last}
