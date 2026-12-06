"""Checks behind the Test buttons in Integrations: is the Google key valid with
both APIs turned on, does the heartbeat URL answer, which repos the GitHub token can read, can
the Linear or Jira key see its team or project, and can the GitHub token read issues in a private
repo (nothing is opened).
Results are plain sentences that say what to change; they never contain the key or the URL.

Uses: httpx, core.targets, app.services.settings, app.services.github, worker.jobs.speed (API
URLs), worker.jobs.http_errors, worker.jobs.trackers.
Used by: app.routes.integrations.
"""

from typing import Any

import httpx
from sqlalchemy.orm import Session

from app.services.github import GitHubError, issues_readable, list_repos
from app.services.repo_hosts import backend
from app.services.settings import get_setting
from core.repo_hosts import RepoError
from core.targets import TargetBlocked, guarded_client
from worker.jobs.http_errors import http_error_text
from worker.jobs.speed import CRUX_URL, PSI_URL
from worker.jobs.trackers.base import TrackerError
from worker.jobs.trackers.connect import open_tracker

GOOGLE_APIS = {
    "psi": (
        "PageSpeed Insights API",
        "https://console.cloud.google.com/apis/library/pagespeedonline.googleapis.com",
    ),
    "crux": (
        "Chrome UX Report API",
        "https://console.cloud.google.com/apis/library/chromeuxreport.googleapis.com",
    ),
}


def _reason(resp: httpx.Response) -> tuple[str, str]:
    """Google's machine-readable reason (API_KEY_INVALID, SERVICE_DISABLED, ...) and message."""
    try:
        err = resp.json().get("error", {})
    except ValueError:
        return "", resp.text[:200]
    for d in err.get("details", []):
        if d.get("reason"):
            return str(d["reason"]), str(err.get("message", ""))
    for e in err.get("errors", []):
        if e.get("reason"):
            return str(e["reason"]), str(err.get("message", ""))
    return "", str(err.get("message", ""))


def _explain(api: str, resp: httpx.Response) -> dict[str, Any]:
    name, enable = GOOGLE_APIS[api]
    reason, message = _reason(resp)
    fail = {
        "API_KEY_INVALID": "Google says this key isn't valid. Copy it again from Google Cloud: "
        "APIs & Services → Credentials.",
        "SERVICE_DISABLED": f"The {name} is turned off for this key's project. Turn it on: "
        f"{enable}",
        "accessNotConfigured": f"The {name} is turned off for this key's project. Turn it on: "
        f"{enable}",
        "API_KEY_SERVICE_BLOCKED": f"This key is limited to other APIs. In Credentials, open the "
        f"key and tick {name} under API restrictions.",
        "API_KEY_IP_ADDRESS_BLOCKED": "This key only allows other IP addresses. Add this "
        "server's public IP under Application restrictions.",
        "API_KEY_HTTP_REFERRER_BLOCKED": "This key is limited to websites (HTTP referrers). The "
        "server calls Google directly: set Application restrictions to IP addresses or None.",
    }
    if reason in fail:
        return {"name": name, "ok": False, "message": fail[reason]}
    if resp.status_code == 429:
        return {"name": name, "ok": True, "message": "Works, but today's free quota is used up."}
    # PageSpeed without a page address answers 400 once the key and API are fine.
    if resp.status_code in (200, 404) or (api == "psi" and resp.status_code == 400):
        return {"name": name, "ok": True, "message": "Works."}
    return {
        "name": name,
        "ok": False,
        "message": f"Google answered {resp.status_code}: {message[:200]}",
    }


def test_google_key(db: Session, client: httpx.Client | None = None) -> dict[str, Any]:
    key = get_setting(db, "google_api_key")
    if not key:
        return {"ok": False, "checks": [], "message": "Save a key first."}
    checks = []
    c = client or httpx.Client(timeout=20)
    try:
        for api in ("psi", "crux"):
            try:
                if api == "psi":
                    resp = c.get(PSI_URL, params={"key": key})
                else:
                    origin = {"origin": "https://www.google.com"}
                    resp = c.post(CRUX_URL, params={"key": key}, json=origin)
                checks.append(_explain(api, resp))
            except httpx.HTTPError as exc:
                name = GOOGLE_APIS[api][0]
                checks.append({"name": name, "ok": False, "message": http_error_text(exc)})
    finally:
        if client is None:
            c.close()
    ok = all(ch["ok"] for ch in checks)
    return {"ok": ok, "checks": checks, "message": "Both APIs work." if ok else ""}


def test_heartbeat(db: Session) -> dict[str, Any]:
    url = get_setting(db, "heartbeat_url")
    if not url:
        return {"ok": False, "checks": [], "message": "Save a ping URL first."}
    try:
        with guarded_client(timeout=15) as client:
            resp = client.get(url)
    except TargetBlocked:
        return {"ok": False, "checks": [], "message": "That address points inside this server."}
    except httpx.HTTPError as exc:
        return {"ok": False, "checks": [], "message": http_error_text(exc)}
    if resp.status_code != 200:
        return {"ok": False, "checks": [], "message": f"The ping answered {resp.status_code}."}
    return {
        "ok": True,
        "checks": [],
        "message": "Ping sent. Your check should show as up now. From here on Gatus pings it "
        "every 5 minutes.",
    }


def test_github(db: Session) -> dict[str, Any]:
    tok = get_setting(db, "github_token")
    if not tok:
        return {"ok": False, "checks": [], "message": "Save a token first."}
    try:
        repos = list_repos(tok)
    except GitHubError as exc:
        return {"ok": False, "checks": [], "message": str(exc)}
    if not repos:
        return {
            "ok": False,
            "checks": [],
            "message": "The token works but can't read any repo. "
            "Add repos to its access on GitHub.",
        }
    n = len(repos)
    return {
        "ok": True,
        "checks": [],
        "message": f"Works. The token can read {n} repo{'s' if n != 1 else ''}.",
    }


ISSUES_PERMISSION = (
    "The token has no Issues permission. Edit it on GitHub: Repository permissions → Issues → "
    "Read and write."
)


def test_github_issues(db: Session) -> dict[str, Any]:
    """GitHub as an issue tracker, with the token GitHub is already connected with: it sees a
    private repo and can read that repo's issues. Opens nothing, so it can't tell read from read
    and write: a read-only token shows at the first sync, with the permission named."""
    tok = get_setting(db, "github_token")
    if not tok:
        return {
            "ok": False,
            "checks": [],
            "message": "Connect GitHub first: Integrations → GitHub.",
        }
    try:
        private = [r["full_name"] for r in list_repos(tok) if r["private"]]
        if not private:
            return {
                "ok": False,
                "checks": [],
                "message": "The token sees no private repo. Issues are only opened in private "
                "repos: add one to the token's repository access on GitHub.",
            }
        if not issues_readable(tok, private[0]):
            return {"ok": False, "checks": [], "message": ISSUES_PERMISSION}
    except GitHubError as exc:
        return {"ok": False, "checks": [], "message": str(exc)}
    n = len(private)
    return {
        "ok": True,
        "checks": [],
        "message": f"Works. The token reads issues in {private[0]}"
        + (f" and sees {n - 1} more private repo{'s' if n != 2 else ''}." if n > 1 else "."),
    }


def test_repo_host(db: Session, key: str) -> dict[str, Any]:
    """GitLab (or another repo host): the token works and how many repos it can read. Reads
    only."""
    try:
        host = backend(db, key)
        repos = host.list_repos()
    except RepoError as exc:
        return {"ok": False, "checks": [], "message": str(exc)}
    name = host.host.name
    if not repos:
        return {
            "ok": False,
            "checks": [],
            "message": f"The token works but can't read any repo on {name}.",
        }
    n = len(repos)
    return {
        "ok": True,
        "checks": [],
        "message": f"Works. The token can read {n} repo{'s' if n != 1 else ''} on "
        f"{host.host.web.removeprefix('https://')}.",
    }


def test_tracker(db: Session, tracker: str) -> dict[str, Any]:
    """Linear, Jira, Plane or Asana: the short check the sync starts with (the key works, it
    sees the team or project). Creates nothing."""
    try:
        with open_tracker(db, tracker) as t:
            return {"ok": True, "message": t.prepare(), "checks": []}
    except TrackerError as exc:
        return {"ok": False, "message": str(exc), "checks": []}
