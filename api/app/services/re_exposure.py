"""RE exposure for one app: the score, what an attacker gets today, and the fix plan ordered by
impact (the weights are core.scoring.RE_WEIGHTS).

A check the site's firewall blocked hasn't looked: its answers read "couldn't check", never
"No", and the score needs one look that got through.
Uses: core.scoring, app.models, app.services (check_results, visit_state, access_check).
Used by: app.routes.re_exposure, app.services.summary, app.mcp_server.
"""

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding
from app.services import access_check, visit_state
from app.services.check_results import BLOCKED, block_now, latest_good
from core.scoring import re_score, re_weight

SEV_ORDER = {"critical": 0, "medium": 1, "info": 2}
RE_SOURCES = ("re_static", "re_probe")

# What an attacker gets, in plain words: (key, label, the finding types that mean "yes", the
# checks that must have run to say "no").
GIVEAWAYS: list[tuple[str, str, tuple[str, ...], tuple[str, ...]]] = [
    (
        "source",
        "Your original source code",
        (
            "re.source_map_public",
            "exposed.git_HEAD",
            "exposed.git_config",
            "exposed.svn_entries",
            "exposed.backup_zip",
        ),
        ("re_static", "exposed"),
    ),
    ("keys", "Secret keys", ("keys.", "re.dom_secret_key"), ("js_checks",)),
    (
        "readable",
        "Readable, unminified code",
        ("re.bundle_readable", "re.dev_build"),
        ("re_static",),
    ),
    (
        "api_map",
        "A map of your API",
        ("re.graphql_introspection", "re.openapi_public"),
        ("re_probe",),
    ),
    ("routes", "Hidden admin routes", ("re.hidden_routes",), ("re_static",)),
    ("hosts", "Internal or staging servers", ("re.internal_urls",), ("re_static",)),
    ("debug", "Debug pages", ("re.debug_endpoints",), ("re_probe",)),
    ("errors", "Stack traces from your errors", ("re.verbose_errors",), ("re_probe",)),
    ("data", "Extra user data in API responses", ("re.overexposed_response",), ("re_probe",)),
    ("logic", "Logic or secrets done in the browser", ("re.client_side_signing",), ("re_static",)),
    ("calls", "Unlimited API calls", ("re.api_no_rate_limit",), ("re_probe",)),
    (
        "database",
        "Database tables anyone can read",
        ("re.supabase_readable",),
        ("re_probe",),
    ),
    ("buckets", "Public storage buckets", ("re.public_buckets",), ("re_probe",)),
    (
        "files",
        "Backups, dumps, logs or settings files",
        ("re.exposed_files",),
        ("re_static",),
    ),
    (
        "accounts",
        "One user's data, readable by another user",
        ("access.other_account_can_read", "access.open_without_login"),
        ("access_check",),
    ),
    (
        "dom",
        "Data, tokens or admin links in the page HTML",
        ("re.dom_state_data", "re.dom_tokens", "re.dom_hidden_admin"),
        ("re_static",),
    ),
]


# Giveaways re_static or js_checks look for inside the code: an obfuscated file hides them, so
# "No" can't be claimed while one is unread. Source maps are still fetched, and an obfuscated
# file isn't readable code.
INSIDE_CODE = {"keys", "routes", "hosts", "logic"}


def _matches(check_id: str, prefixes: tuple[str, ...]) -> bool:
    return any(check_id == p or (p.endswith(".") and check_id.startswith(p)) for p in prefixes)


def has_run(db: Session, app_id: int) -> bool:
    return (
        db.scalar(
            select(CheckResult.id)
            .where(
                CheckResult.app_id == app_id,
                CheckResult.source.in_(RE_SOURCES),
                CheckResult.data[BLOCKED].as_string().is_(None),
            )
            .limit(1)
        )
        is not None
    )


def _open_weighted(db: Session, app_id: int) -> list[Finding]:
    rows = db.scalars(select(Finding).where(Finding.app_id == app_id, Finding.status == "open"))
    return [f for f in rows if re_weight(f.check_id, f.severity)]


def score(db: Session, app_id: int) -> int | None:
    """The RE exposure score, or None until an RE check has run and seen the site."""
    if not has_run(db, app_id):
        return None
    # Two columns per open issue, not the whole row with its evidence: Home asks for every app.
    rows = db.execute(
        select(Finding.check_id, Finding.severity).where(
            Finding.app_id == app_id, Finding.status == "open"
        )
    )
    return re_score((cid, sev) for cid, sev in rows if re_weight(cid, sev))


def _plan_item(f: Finding) -> dict[str, Any]:
    return {
        "id": f.id,
        "check_id": f.check_id,
        "severity": f.severity,
        "weight": re_weight(f.check_id, f.severity),
        "title": f.title,
        "location": f.location,
        "summary": f.summary,
        "fix": f.fix,
        "fix_prompt": (f.evidence or {}).get("fix_prompt")
        or f"SecFlash found: {f.title}. Where: {f.location}.\nFix: {f.fix}",
    }


NEEDS_ACCOUNTS = "Not checked: needs two test accounts (App settings, Test login)"


def build(db: Session, app: App) -> dict[str, Any]:
    open_rows = _open_weighted(db, app.id)
    ran = {
        s
        for s in db.scalars(
            select(CheckResult.source)
            .where(CheckResult.app_id == app.id, CheckResult.data[BLOCKED].as_string().is_(None))
            .distinct()
        )
    }
    needed = {n for *_, needs in GIVEAWAYS for n in needs}
    blocks = {n: b for n in needed if (b := block_now(db, app.id, n)) is not None}
    latest = latest_good(db, app.id, "re_static")
    static = (latest.data or {}) if latest else {}
    unreadable: list[str] = list(static.get("unreadable", []))
    gives: list[dict[str, Any]] = []
    for key, label, prefixes, needs in GIVEAWAYS:
        hit = any(_matches(f.check_id, prefixes) for f in open_rows)
        # "No" only when a check that looks for it has run; otherwise we don't know yet.
        known = hit or any(n in ran for n in needs)
        note = None
        if known and not hit and unreadable and key in INSIDE_CODE:
            known = False
            note = "Some files are obfuscated, so this couldn't be checked"
        if not hit and any(n in blocks for n in needs):
            # The newest look got the firewall's page: an older "No" isn't today's answer.
            known = False
            note = "The site's firewall blocked the visit, so this couldn't be checked"
        if key == "accounts" and not hit:
            # The logged-in visit only says "No" when its newest run signed in and looked.
            looked, why = access_check.state(db, app.id)
            known = bool(looked)
            # Never run: say what it needs, so an unknown row is never left unexplained.
            note = (why or None) if looked is False else None if looked else NEEDS_ACCOUNTS
        gives.append({"key": key, "label": label, "exposed": hit if known else None, "note": note})
    open_rows.sort(
        key=lambda f: (
            -re_weight(f.check_id, f.severity),
            SEV_ORDER.get(f.severity, 9),
            -f.last_seen.timestamp(),
        )
    )
    return {
        "app_id": app.id,
        "score": re_score((f.check_id, f.severity) for f in open_rows)
        if ran & set(RE_SOURCES)
        else None,
        "checked": bool(ran & set(RE_SOURCES)),
        "framework": (latest.data or {}).get("framework") if latest else None,
        "gives_away": gives,
        "unreadable_files": unreadable,
        # What the JavaScript tells a reader, parsed: API calls (method, URL) and routes.
        "endpoints": static.get("endpoints", []),
        "routes": static.get("routes", []),
        "plan": [_plan_item(f) for f in open_rows],
        "blocked": _shown_block(db, app.id, blocks),
    }


def _shown_block(
    db: Session, app_id: int, blocks: dict[str, dict[str, Any]]
) -> dict[str, Any] | None:
    """The block the page shows: the page visit's when it has one, else another blocked check's."""
    if not blocks:
        return None
    source = "page_visit" if "page_visit" in blocks else sorted(blocks)[0]
    return visit_state.visit_block(db, app_id, source) or visit_state.visit_block(db, app_id)
