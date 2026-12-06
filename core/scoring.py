"""Scores per area (0-100) and overall, from open findings and the latest results.

90+ is green, 50-89 orange, under 50 red (design doc). Simple and explainable:
each open issue takes points off its area; speed is PageSpeed Insights' own score.
The RE exposure score (what a reverse engineer gets) weighs each kind of giveaway once.
Uses: nothing. Used by: app.services.summary, app.services.reports.
"""

from collections.abc import Iterable

STORE_PREFIX = "code.store."  # store rules: category "store", no score takes points for them
PENALTY = {"critical": 25, "medium": 8, "info": 1}
AREA_CATEGORIES = {
    "security": {"security", "scripts", "privacy"},
    "email": {"email"},
}


# How much each finding type gives a reverse engineer, out of 100.
RE_WEIGHTS: dict[str, int] = {
    "re.source_map_public": 30,
    "re.overexposed_response": 20,
    "re.graphql_introspection": 15,
    "re.debug_endpoints": 15,
    "re.bundle_readable": 10,
    "re.internal_urls": 10,
    "re.hidden_routes": 10,
    "re.dev_build": 10,
    "re.openapi_public": 10,
    "re.verbose_errors": 10,
    "re.api_no_rate_limit": 10,
    "re.dom_secret_key": 30,
    "re.exposed_files": 30,
    "re.supabase_readable": 30,
    # The logged-in visit proved one account reads another's data (worker.jobs.access).
    "access.other_account_can_read": 30,
    "access.open_without_login": 30,
    "access.other_account_in_response": 10,
    "access.same_for_other_account": 3,
    "re.public_buckets": 15,
    "re.dom_state_data": 15,
    "re.client_view_state": 10,
    "re.dom_tokens": 15,
    "re.dom_hidden_admin": 5,
    "re.dom_client_values": 5,
    "re.client_side_signing": 5,
    "re.webmcp_declared": 5,
    "re.comments_left": 3,
    "re.html_comments": 3,
    "re.head_leaks": 3,
    "re.dom_debug_state": 3,
    "re.suspicious_links": 3,
    "re.generator_version": 3,
    "headers.version_leak": 3,
}
# Findings from other checks that hand over the source or a secret: the biggest giveaways.
RE_SOURCE_LEAKS = {
    "exposed.git_HEAD",
    "exposed.git_config",
    "exposed.svn_entries",
    "exposed.backup_zip",
}
RE_TOP_WEIGHT = 30


def re_weight(check_id: str, severity: str) -> int:
    """Weight of one open finding in the RE exposure score; 0 when it isn't an RE giveaway."""
    if check_id in RE_WEIGHTS:
        return RE_WEIGHTS[check_id]
    if check_id in RE_SOURCE_LEAKS:
        return RE_TOP_WEIGHT
    # Secret keys in JS. Public-by-design keys (Stripe pk_, Google browser keys) come as info.
    if check_id.startswith("keys.") and severity in ("critical", "medium"):
        return RE_TOP_WEIGHT
    return 0


def re_score(open_findings: Iterable[tuple[str, str]]) -> int:
    """open_findings: (check_id, severity) pairs. Each finding type counts once, however many
    files it shows up in, so one bad bundle can't zero the score by itself."""
    worst: dict[str, int] = {}
    for check_id, sev in open_findings:
        w = re_weight(check_id, sev)
        if w:
            worst[check_id] = max(worst.get(check_id, 0), w)
    return max(0, 100 - sum(worst.values()))


def area_score(severities: Iterable[str]) -> int:
    return max(0, 100 - sum(PENALTY.get(s, 0) for s in severities))


def scores(
    open_findings: list[tuple[str, str]],
    speed: float | None,
    uptime_30d: float | None,
    email_checked: bool,
    re_exposure: int | None = None,
) -> dict[str, int | None]:
    """open_findings: (category, severity) pairs. Returns speed, security, uptime, email,
    re_exposure, overall; None where there is no data yet. RE findings (category "re") have
    their own score, passed in, and don't count toward security."""
    out: dict[str, int | None] = {"speed": round(speed) if speed is not None else None}
    for area, cats in AREA_CATEGORIES.items():
        out[area] = area_score(s for c, s in open_findings if c in cats)
    if not email_checked:
        out["email"] = None
    out["uptime"] = round(uptime_30d * 100) if uptime_30d is not None else None
    out["re_exposure"] = re_exposure
    vals = [v for v in out.values() if v is not None]
    out["overall"] = round(sum(vals) / len(vals)) if vals else None
    return out


# Which score each report group shows (core.codes groups -> keys of scores()).
GROUP_SCORE_KEY = {
    "security": "security",
    "exposure": "re_exposure",
    "speed": "speed",
    "email": "email",
}


def finding_points(group: str, check_id: str, severity: str) -> int:
    """Points one open finding costs its group's score: the RE weight in Exposure (each kind
    counted once there), the severity penalty elsewhere. Orders the report's Fix first. A store
    rule (app store readiness, not security) costs nothing."""
    if check_id.startswith(STORE_PREFIX):
        return 0
    if group == "exposure":
        return re_weight(check_id, severity) or PENALTY.get(severity, 0)
    return PENALTY.get(severity, 0)


def overall_of(group_scores: Iterable[int | None]) -> int | None:
    """The report's overall score: the average of the groups that have a score in this scan."""
    vals = [v for v in group_scores if v is not None]
    return round(sum(vals) / len(vals)) if vals else None
