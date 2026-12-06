"""Raw check errors turned into plain sentences with the fix, for the report: "CrUX (mobile): HTTP
403 from chromeuxreport.googleapis.com" becomes "Real-visitor data (Chrome UX Report) isn't turned
on for your Google key..." with a link to turn it on. Only errors with a clear meaning are mapped;
anything else is returned as it was. The mapped text never contains a key or a URL with one.
GitHub API answers (the issues sync) get their own words, a 403 naming the missing permission.

Uses: app.services.integrations (GOOGLE_APIS, the Google Cloud pages). Used by:
app.services.report_runs (the outcome of a check that didn't finish cleanly),
worker.jobs.github_issues.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from app.services.integrations import GOOGLE_APIS


@dataclass(frozen=True)
class Plain:
    text: str
    # A link that fixes it: {"label", "href"} for an outside page, {"label", "to"} for ours.
    action: dict[str, str] | None = None
    # The check part the error is about ("crux" = only the real-visitor numbers).
    part: str = ""


_HTTP = re.compile(r"HTTP (\d{3}) from ([\w.-]+)")
_TRANSPORT = re.compile(
    r"(\w*(?:Timeout|ConnectError|NetworkError|ProtocolError)) talking to ([\w.-]+)"
)
_GOOGLE_KEY = {"label": "Check the Google key", "to": "?integrations=google"}


def _crux(status: int) -> Plain | None:
    name, enable = GOOGLE_APIS["crux"]
    if status == 403:
        return Plain(
            f"Real-visitor data ({name.removesuffix(' API')}) isn't turned on for your Google "
            "key. Optional: turn it on in Google Cloud and the next report adds real-visitor "
            "numbers.",
            {"label": "Turn it on in Google Cloud", "href": enable},
            "crux",
        )
    if status == 404:
        return Plain(
            "Google has no real-visitor data for this site yet. It needs a few hundred Chrome "
            "visits a month first.",
            None,
            "crux",
        )
    if status == 429:
        return Plain(
            "Today's free Google quota for real-visitor data is used up. It resets each day; "
            "run the speed test again tomorrow.",
            None,
            "crux",
        )
    if status in (400, 401):
        return Plain(
            "Google didn't accept the key for real-visitor data. Check the key in Settings → "
            "Integrations.",
            _GOOGLE_KEY,
            "crux",
        )
    return None


def _psi(status: int) -> Plain | None:
    name, enable = GOOGLE_APIS["psi"]
    if status == 403:
        return Plain(
            f"Google refused the speed test: the {name} isn't turned on for your Google key, or "
            "the key is limited to other APIs. Turn it on in Google Cloud.",
            {"label": "Turn it on in Google Cloud", "href": enable},
        )
    if status == 429:
        return Plain(
            "Today's free PageSpeed Insights quota is used up. It resets each day; run the "
            "speed test again tomorrow.",
        )
    if status in (400, 401):
        return Plain(
            "Google didn't accept the request. Check the Google key in Integrations; "
            "if it's fine, the page may not be reachable from Google.",
            _GOOGLE_KEY,
        )
    if status >= 500:
        return Plain(
            "PageSpeed Insights couldn't load the page (Google answered with a server error). "
            "That's often a slow or blocked page; run it again later."
        )
    return None


_GITHUB_CARD = {"label": "Open the GitHub card", "to": "?integrations=github"}
# The optional GitHub issues sync needs one more token permission than the code scan.
GITHUB_ISSUES_PERMISSION = (
    "The GitHub token can't write issues in this repo. Opening GitHub issues needs one more "
    "permission: on GitHub, edit the token and set Repository permissions → Issues to Read and "
    "write. Then the next report syncs them."
)


def _github(status: int) -> Plain | None:
    if status == 403:
        return Plain(GITHUB_ISSUES_PERMISSION, _GITHUB_CARD)
    if status == 429:
        return Plain(
            "GitHub's rate limit for this token was reached. The rest syncs after the next report."
        )
    if status == 401:
        return Plain(
            "GitHub says the token isn't valid or has expired. Make a new one.", _GITHUB_CARD
        )
    if status in (404, 410):
        return Plain(
            "GitHub has no issues for this repo: the repo is gone, the token can't see it, or "
            "Issues are turned off in the repo's settings."
        )
    if status >= 500:
        return Plain("GitHub had a server error. Usually temporary; the next report tries again.")
    return None


def _generic(status: int, host: str) -> Plain | None:
    if status == 429:
        return Plain(f"{host} asked SecFlash to slow down (too many requests). Run it again later.")
    if status in (401, 403):
        return Plain(f"{host} refused the request (HTTP {status}: no access).")
    if status == 404:
        return Plain(f"{host} answered “not found” (HTTP 404).")
    if status >= 500:
        return Plain(
            f"{host} had a server error (HTTP {status}). Usually temporary; run it again later."
        )
    return None


_RULES: list[tuple[re.Pattern[str], Callable[[re.Match[str]], Plain | None]]] = [
    (
        re.compile(r"Remote branch (\S+) not found", re.IGNORECASE),
        lambda m: Plain(
            f"Couldn't download the repo: it has no branch named “{m.group(1)}”. Set the right "
            "branch in App settings.",
            {"label": "Open App settings", "to": "app-settings"},
        ),
    ),
    (
        re.compile(r"Repository not found|could not read Username|Authentication failed", re.I),
        lambda m: Plain(
            "Couldn't download the repo: GitHub says it doesn't exist or the token can't read it. "
            "Check the repo name and the GitHub token.",
            {"label": "Check the GitHub token", "to": "?integrations=github"},
        ),
    ),
]


def plain_error(text: str, app_id: int | None = None) -> Plain:
    """The plain version of one raw error line (unchanged when its meaning isn't clear)."""
    raw = (text or "").strip()
    out: Plain | None = None
    for pattern, build in _RULES:
        m = pattern.search(raw)
        if m:
            out = build(m)
            break
    if out is None and (m := _HTTP.search(raw)):
        status, host = int(m.group(1)), m.group(2)
        if host == "chromeuxreport.googleapis.com" or raw.lower().startswith("crux"):
            out = _crux(status)
        elif host in ("www.googleapis.com", "pagespeedonline.googleapis.com"):
            out = _psi(status)
        elif host == "api.github.com":
            out = _github(status)
        else:
            out = _generic(status, host)
    if out is None and (m := _TRANSPORT.search(raw)):
        host = m.group(2)
        what = "Real-visitor data" if raw.lower().startswith("crux") else host
        out = Plain(
            f"{what} took too long to answer or couldn't be reached. Usually temporary; run it "
            "again later.",
            None,
            "crux" if raw.lower().startswith("crux") else "",
        )
    if out is None:
        return Plain(raw)
    if out.action and out.action.get("to") == "app-settings":
        to = f"/apps/{app_id}/settings" if app_id is not None else "/apps"
        out = Plain(out.text, {**out.action, "to": to}, out.part)
    return out


def plain_errors(errors: list[str], app_id: int | None = None) -> list[Plain]:
    """Each distinct plain error once, in order (mobile and desktop often fail the same way)."""
    seen: dict[str, Plain] = {}
    for e in errors:
        p = plain_error(e, app_id)
        seen.setdefault(p.text, p)
    return list(seen.values())
