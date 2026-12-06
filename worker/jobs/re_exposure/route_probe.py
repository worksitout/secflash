"""Asks the live site about the private-looking routes a bundle names (re.hidden_routes). A route
that redirects to a login page, or answers 401 or 403 without one, is guarded: the bundle naming it
tells an attacker little. When every route asked about is guarded the finding drops to info; if any
answers with a page, or the answer can't be read, it stays as it was. One GET each, redirects not
followed, through the SSRF-guarded client.
Uses: httpx, core.findings, core.targets. Used by: worker.jobs.re_exposure.static.
"""

import re
from urllib.parse import urljoin, urlsplit

import httpx

from core.findings import FindingIn, Severity
from core.targets import TargetBlocked

MAX_PROBED = 12
GUARDED = frozenset({401, 403})
_LOGIN = re.compile(r"(?i)log-?in|sign-?in|sso|auth|account|session|oauth|saml|\bcas\b")
NOTE = (
    " Asked the live site: every route redirects to a login or answers 401/403, so it is guarded."
)


def _guarded(client: httpx.Client, base: str, route: str) -> tuple[int | None, bool]:
    """(status, whether that answer guards the route). (None, False) when it couldn't be asked."""
    try:
        r = client.get(urljoin(base, route), follow_redirects=False)
    except (httpx.HTTPError, TargetBlocked):
        return None, False
    if r.status_code in GUARDED:
        return r.status_code, True
    if 300 <= r.status_code < 400:
        where = urlsplit(r.headers.get("location", ""))
        return r.status_code, bool(_LOGIN.search(f"{where.path}?{where.query}"))
    return r.status_code, False


def lower_if_guarded(client: httpx.Client, base: str, finding: FindingIn) -> FindingIn:
    """The hidden-routes finding, lowered to info when every route asked about is guarded."""
    routes = [r for r in (finding.evidence or {}).get("routes") or [] if str(r).startswith("/")]
    if finding.check_id != "re.hidden_routes" or not routes:
        return finding
    asked = routes[:MAX_PROBED]
    answers = {r: _guarded(client, base, r) for r in asked}
    ev = {**(finding.evidence or {}), "probed": {r: s for r, (s, _) in answers.items()}}
    total = int((finding.evidence or {}).get("route_count") or len(routes))
    if all(ok for _, ok in answers.values()) and len(asked) == total:
        return finding.model_copy(
            update={
                "severity": Severity.info,
                "summary": (finding.summary or "").strip() + NOTE,
                "evidence": ev,
            }
        )
    return finding.model_copy(update={"evidence": ev})
