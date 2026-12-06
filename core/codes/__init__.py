"""The SecFlash code catalogue: each kind of finding has a stable SF-<GROUP>-<number> code, the same
everywhere. Four report groups (Security, Exposure, Speed, Email and domain), hundreds digit =
subgroup; never reused or renumbered (tests/test_codes.py). Threats, hosting, servers, uptime and
detections have codes too (SF-THR, SF-CLD, SF-SRV, SF-UPT, SF-DET) but no place in a report:
row_code() leaves them out. resolve() maps a check_id: exact, longest prefix, then the group's
logged "Other".
Uses: core.codes.*. Used by: app.services.reports, app.schemas, app.routes.issues, app.mcptools.
"""

import logging
from typing import Any

from core.codes.access import ACCESS_CODES
from core.codes.build import BUILD
from core.codes.cloud import CLOUD_GROUP, FOUND, HOSTING
from core.codes.cloud_accounts import ACCOUNTS
from core.codes.cloud_backups import BACKUPS
from core.codes.cloud_coolify_neon import COOLIFY, NEON
from core.codes.cloud_exposure import CLOUD_EXPOSURE
from core.codes.cloud_github import GITHUB_REPOS
from core.codes.cloud_hosting import CLOUD_HOSTING
from core.codes.cloud_protection import CLOUDFLARE_PROTECTION
from core.codes.cloud_setup import CLOUD_SETUP
from core.codes.cloud_stripe_tailscale import STRIPE, TAILSCALE
from core.codes.cloud_supabase import SUPABASE
from core.codes.controls import with_controls
from core.codes.detections import DETECTIONS, DETECTIONS_GROUP
from core.codes.detections_events import DETECTIONS_EVENTS
from core.codes.detections_malware import DETECTIONS_MALWARE
from core.codes.email import EMAIL
from core.codes.exposure import EXPOSURE
from core.codes.exposure_keys import EXPOSURE_KEYS
from core.codes.exposure_pages import EXPOSURE_PAGES
from core.codes.exposure_routes import EXPOSURE_ROUTES
from core.codes.look_only import LOOK_ONLY
from core.codes.model import Code, Group, Preset, Snippet, Subgroup
from core.codes.owasp import OWASP_BY_ID, OWASP_EDITION, OWASP_TITLE, OWASP_TOP10, OwaspCategory
from core.codes.repo_agents import REPO_AGENTS
from core.codes.repo_code import REPO_CODE
from core.codes.repo_images import REPO_IMAGES
from core.codes.repo_libs import REPO_LIBS
from core.codes.repo_mobile import REPO_MOBILE
from core.codes.repo_mobile_apps import REPO_MOBILE_APPS
from core.codes.repo_models_mcp import REPO_MODELS_MCP
from core.codes.repo_patterns import REPO_PATTERNS
from core.codes.repo_platform_code import REPO_PLATFORM_CODE
from core.codes.repo_rules import REPO_RULES
from core.codes.repo_served import REPO_SERVED
from core.codes.repo_sql import REPO_SQL
from core.codes.repo_store import REPO_STORE
from core.codes.repo_switches import REPO_SWITCHES
from core.codes.repo_workflows import REPO_WORKFLOWS
from core.codes.security import SECURITY
from core.codes.server import PORTS_SSH_ACCOUNTS, SERVER_GROUP
from core.codes.server_system import CONTAINERS, SYSTEM_HEALTH_INSIDE
from core.codes.site_pages import SITE_PAGES
from core.codes.site_watch import SITE_WATCH
from core.codes.speed import SPEED
from core.codes.threats import THREATS, THREATS_GROUP
from core.codes.uptime import UPTIME, UPTIME_GROUP
from core.codes.zap import ZAP

__all__ = [
    "ALL_GROUPS",
    "CODES",
    "GROUPS",
    "OWASP_BY_ID",
    "OWASP_EDITION",
    "OWASP_TITLE",
    "OWASP_TOP10",
    "Code",
    "Group",
    "OwaspCategory",
    "Preset",
    "Snippet",
    "Subgroup",
    "by_code",
    "codes_in_owasp",
    "group_for",
    "resolve",
    "row_code",
    "with_code",
]

log = logging.getLogger("secflash.codes")

GROUPS: tuple[Group, ...] = (
    Group(
        "security",
        "SEC",
        "Security",
        (
            Subgroup(100, "Security headers", ("headers", "cors")),
            Subgroup(200, "Encryption (TLS)", ("tls", "headers")),
            Subgroup(
                300,
                "Firewall and hosting",
                ("waf_present", "attack_surface", "exposed", "admin_panels"),
            ),
            Subgroup(400, "Third-party scripts", ("page_visit", "js_checks")),
            Subgroup(500, "Privacy and cookies", ("page_visit",)),
            Subgroup(
                600, "Attack tests (ZAP)", ("zap_baseline", "zap_full", "api_test", "kev_check")
            ),
            Subgroup(700, "Code", ("code_scan",)),
            Subgroup(800, "CI pipelines", ("code_scan",)),
            Subgroup(900, "Store rules", ("code_scan",)),
        ),
    ),
    Group(
        "exposure",
        "EXP",
        "Exposure",
        (
            Subgroup(100, "Source and bundles", ("re_static", "exposed")),
            Subgroup(200, "Routes and endpoints", ("re_static", "re_probe", "exposed")),
            Subgroup(300, "Keys and tokens", ("js_checks", "page_visit", "exposed")),
            Subgroup(400, "Leftovers in pages", ("page_visit", "re_static", "exposed")),
            Subgroup(500, "Access between accounts", ("access_check",)),
            Subgroup(600, "Mobile build", ("build_check",)),
        ),
    ),
    Group(
        "speed",
        "SPD",
        "Speed",
        (
            Subgroup(100, "Performance", ("speed",)),
            Subgroup(200, "Accessibility", ("speed",)),
            Subgroup(300, "Best practices", ("speed",)),
            Subgroup(400, "Real visitors (Chrome)", ("speed",)),
            Subgroup(500, "Capacity (load test)", ("load_test",)),
        ),
    ),
    Group(
        "email",
        "EML",
        "Email and domain",
        (
            Subgroup(100, "Spoofing protection", ("email_dns", "dns_hygiene")),
            Subgroup(200, "Domain", ("tls", "lookalike", "dns_hygiene")),
        ),
    ),
)
# Every group the codes belong to: the report's four, then the ones with a page of their own.
ALL_GROUPS: tuple[Group, ...] = (
    *GROUPS,
    THREATS_GROUP,
    CLOUD_GROUP,
    SERVER_GROUP,
    UPTIME_GROUP,
    DETECTIONS_GROUP,
)
_GROUP_BY_CODE = {g.code: g for g in ALL_GROUPS}
_REPORT_GROUPS = frozenset(g.code for g in GROUPS)

# Every group keeps an "Other" catch-all (subgroup 0) for check_ids nothing else matches.
OTHER: dict[str, Code] = {
    "SEC": Code("SF-SEC-099", "Other security finding", catch_all=True),
    "EXP": Code("SF-EXP-099", "Other exposure finding", ("re.",), catch_all=True),
    "SPD": Code("SF-SPD-099", "Other speed finding", catch_all=True),
    "EML": Code("SF-EML-099", "Other email or domain finding", catch_all=True),
    "CLD": Code("SF-CLD-099", "Other hosting finding", ("cloud.",), catch_all=True),
    "SRV": Code("SF-SRV-099", "Other server finding", ("server.",), catch_all=True),
    "UPT": Code("SF-UPT-099", "Other uptime finding", ("uptime.",), catch_all=True),
    "DET": Code("SF-DET-099", "Other detection", ("detect.", "sitewatch."), catch_all=True),
}

CODES: tuple[Code, ...] = (
    *SECURITY,
    *SITE_PAGES,
    *REPO_CODE,
    *REPO_WORKFLOWS,
    *ZAP,
    *EXPOSURE,
    *EXPOSURE_ROUTES,
    *EXPOSURE_KEYS,
    *EXPOSURE_PAGES,
    *ACCESS_CODES,
    *SPEED,
    *EMAIL,
    *LOOK_ONLY,
    *THREATS,
    *HOSTING,
    *SUPABASE,
    *PORTS_SSH_ACCOUNTS,
    *CONTAINERS,
    *SYSTEM_HEALTH_INSIDE,
    *UPTIME,
    *CLOUDFLARE_PROTECTION,
    *BACKUPS,
    *DETECTIONS,
    *DETECTIONS_EVENTS,
    *GITHUB_REPOS,
    *REPO_AGENTS,
    *REPO_MODELS_MCP,
    *REPO_RULES,
    *REPO_SQL,
    *REPO_MOBILE,
    *REPO_MOBILE_APPS,
    *REPO_PATTERNS,
    *REPO_SWITCHES,
    *REPO_PLATFORM_CODE,
    *REPO_SERVED,
    *REPO_IMAGES,
    *REPO_LIBS,
    *REPO_STORE,
    *BUILD,
    *CLOUD_EXPOSURE,
    *ACCOUNTS,
    *FOUND,
    *CLOUD_SETUP,
    *CLOUD_HOSTING,
    *COOLIFY,
    *NEON,
    *STRIPE,
    *TAILSCALE,
    *SITE_WATCH,
    *DETECTIONS_MALWARE,  # the malware watch (2026-11-27, branch work/malware-watch)
    *OTHER.values(),
)
# NIST SP 800-53 control labels, and the CWEs core.codes.controls adds to a few codes.
CODES = with_controls(CODES)
_BY_CODE: dict[str, Code] = {}
_EXACT: dict[str, Code] = {}
_PREFIX: list[tuple[str, Code]] = []
for _c in CODES:
    if _c.code in _BY_CODE:
        raise ValueError(f"duplicate code {_c.code}")
    _BY_CODE[_c.code] = _c
    for _m in _c.match:
        if _m.endswith("."):
            _PREFIX.append((_m, _c))
        elif _m in _EXACT:
            raise ValueError(f"check_id {_m} has two codes")
        else:
            _EXACT[_m] = _c
_PREFIX.sort(key=lambda p: -len(p[0]))

# A finding's category picks the group when its check_id is unknown.
CATEGORY_GROUP = {
    "security": "SEC",
    "scripts": "SEC",
    "privacy": "SEC",
    "code": "SEC",
    "store": "SEC",
    "re": "EXP",
    "speed": "SPD",
    "email": "EML",
    "uptime": "UPT",
}


def by_code(code: str) -> Code | None:
    return _BY_CODE.get(code)


def codes_in_owasp(category_ids: list[str]) -> set[str]:
    """The SF codes labelled with any of these OWASP Top 10 categories ("A05")."""
    wanted = {c.upper() for c in category_ids}
    return {c.code for c in CODES if wanted.intersection(c.owasp)}


def group_for(code: Code) -> Group:
    return _GROUP_BY_CODE[code.group_code]


def resolve(check_id: str, category: str = "") -> Code:
    """The code of a finding kind. An unknown check_id falls back to its category's "Other" code
    and is logged, never raised."""
    hit = _EXACT.get(check_id)
    if hit is not None:
        return hit
    for prefix, code in _PREFIX:
        if check_id.startswith(prefix):
            return code
    group = CATEGORY_GROUP.get(category, "SEC")
    log.warning(
        "no SecFlash code for check_id %r (category %r); using %s", check_id, category, group
    )
    return OTHER[group]


def row_code(check_id: str, category: str = "") -> Code | None:
    """The code of a finding that belongs in a report; None for one that doesn't (an app being
    down is Monitoring's, so it has a code but no row, no score and no New or Fixed line)."""
    code = resolve(check_id, category)
    return code if code.group_code in _REPORT_GROUPS else None


def with_code(result: dict[str, Any]) -> dict[str, Any]:
    """A stored server or hosting result with its code. Those are JSON lists kept as checks wrote
    them, so the code is worked out on the way out, as it is for findings rows."""
    code = resolve(str(result.get("check_id", "")), str(result.get("category", "")))
    return {**result, "code": code.code}
