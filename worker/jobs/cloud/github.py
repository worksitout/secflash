"""GitHub, with the token from Integrations: for each linked repo, whether its default branch is
protected, Dependabot alerts and security updates are on, secret scanning and push protection are
on, and code scanning is set up. Only ever sends GET requests, to GitHub's API host. A part the
token may not read says "needs more permission" and the rest runs; a part a private repo's plan
doesn't include says "unavailable" and is never a finding.

Uses: app.services.github (client, REPO_RE), worker.jobs.cloud (base, github_findings).
Used by: worker.jobs.cloud.
"""

from collections.abc import Callable
from functools import partial
from typing import Any
from urllib.parse import quote

import httpx

from app.services.github import REPO_RE, client
from core.findings import FindingIn
from worker.jobs.cloud import github_findings as found
from worker.jobs.cloud.base import CloudError, Refused, Skipped

ON, OFF, UNAVAILABLE, NEEDS_PERMISSION = "on", "off", "unavailable", "needs_permission"
ADMIN = "Administration: Read-only"
CODE_SCANNING = "Code scanning alerts: Read-only"
REPO_ACCESS = "Repository access"
PASSED_ON = (200, 204, 301, 403, 404)
# GitHub's words when a fine-grained token lacks a permission (REST docs, troubleshooting page).
PERMISSION_GAP = "Resource not accessible"
# Ruleset rules that stop a direct or destructive push to the branch.
PROTECTING = {"pull_request", "non_fast_forward", "deletion", "update", "required_status_checks"}


def _message(r: httpx.Response) -> str:
    try:
        body = r.json()
    except ValueError:
        return ""
    return str(body.get("message", "")) if isinstance(body, dict) else ""


def _get(c: httpx.Client, path: str, **params: Any) -> httpx.Response:
    """One GET. What stops the whole check raises here: no answer, a dead token, a rate limit, a
    server error. The answers in PASSED_ON mean something different per part, so they come back."""
    try:
        r = c.get(path, params=params)
    except httpx.HTTPError as exc:
        raise CloudError(f"Couldn't reach GitHub: {type(exc).__name__}") from exc
    limited = r.headers.get("x-ratelimit-remaining") == "0" or "rate limit" in _message(r).lower()
    if r.status_code == 429 or (r.status_code == 403 and limited):
        raise CloudError("GitHub says too many requests. The next check tries again.")
    if r.status_code == 401:
        raise CloudError("GitHub says the token isn't valid or has expired. Make a new one.")
    if r.status_code not in PASSED_ON:
        raise CloudError(f"GitHub answered HTTP {r.status_code} for {path}.")
    return r


def _readable(r: httpx.Response, private: bool) -> httpx.Response | None:
    """The answer when the part could be read. None when GitHub refuses for another reason than
    the token on a private repo: its plan doesn't include the feature. Refused when the token
    lacks the permission."""
    if r.status_code != 403:
        return r
    if private and PERMISSION_GAP not in _message(r):
        return None
    raise Refused("The token lacks a permission.")


def _repo(c: httpx.Client, repo: str) -> dict[str, Any]:
    """The repo's own answer. Anything but 200 (not shared with the token, renamed, gone) is a
    repo the token can't see."""
    r = _get(c, f"/repos/{repo}")
    if r.status_code != 200:
        raise Refused(f"The token can't see {repo}.")
    return dict(r.json())


def _branch_protection(c: httpx.Client, repo: str, branch: str, private: bool) -> str:
    """Rulesets first (any token can read the rules on a branch), then classic protection."""
    name = quote(branch, safe="")
    rules = _get(c, f"/repos/{repo}/rules/branches/{name}")
    listed = rules.json() if rules.status_code == 200 else []
    if any(isinstance(rule, dict) and rule.get("type") in PROTECTING for rule in listed):
        return ON
    r = _readable(_get(c, f"/repos/{repo}/branches/{name}/protection"), private)
    if r is None:
        return UNAVAILABLE
    return ON if r.status_code == 200 else OFF


def _dependabot(c: httpx.Client, repo: str, private: bool) -> tuple[str, str]:
    """(alerts, security updates). Paused updates count as off: nothing opens a pull request."""
    alerts = _readable(_get(c, f"/repos/{repo}/vulnerability-alerts"), private)
    updates = _readable(_get(c, f"/repos/{repo}/automated-security-fixes"), private)
    if alerts is None or updates is None:
        return UNAVAILABLE, UNAVAILABLE
    fixing = updates.status_code == 200 and updates.json().get("enabled") is True
    running = fixing and not updates.json().get("paused")
    return (ON if alerts.status_code == 204 else OFF), (ON if running else OFF)


def _secret_scanning(info: dict[str, Any], private: bool) -> tuple[str, str]:
    """(secret scanning, push protection), from the repo's own answer. GitHub shows this block
    only to a token that may read the repo's administration. On a private repo "disabled" can
    mean switched off or not bought, and nothing here tells the two apart."""
    block = info.get("security_and_analysis")
    if not isinstance(block, dict):
        raise Refused("The token can't read the repo's security settings.")

    def state(key: str) -> str:
        if (block.get(key) or {}).get("status") == "enabled":
            return ON
        return UNAVAILABLE if private else OFF

    return state("secret_scanning"), state("secret_scanning_push_protection")


def _default_setup(c: httpx.Client, repo: str, private: bool) -> str:
    r = _readable(_get(c, f"/repos/{repo}/code-scanning/default-setup"), private)
    if r is None:
        return UNAVAILABLE
    return ON if r.status_code == 200 and r.json().get("state") == "configured" else OFF


def _analyses(c: httpx.Client, repo: str, private: bool) -> str:
    """A workflow of your own or another tool uploading results counts as set up too."""
    r = _readable(_get(c, f"/repos/{repo}/code-scanning/analyses", per_page=1), private)
    if r is None:
        return UNAVAILABLE
    return ON if r.status_code == 200 and r.json() else OFF


def _code_scanning(c: httpx.Client, repo: str, private: bool, skipped: Skipped) -> str:
    ids = [f"cloud.github.code_scanning_off.{repo}"]
    setup = skipped.read(
        "Code scanning setup", ADMIN, ids, partial(_default_setup, c, repo, private)
    )
    if setup in (ON, UNAVAILABLE):
        return setup
    results = skipped.read(
        "Code scanning results", CODE_SCANNING, ids, partial(_analyses, c, repo, private)
    )
    if results == ON:
        return ON
    if setup is None or results is None:
        return NEEDS_PERMISSION
    return results


def _pair(
    skipped: Skipped, check: str, ids: list[str], fetch: Callable[[], tuple[str, str]]
) -> tuple[str, str]:
    return skipped.read(check, ADMIN, ids, fetch) or (NEEDS_PERMISSION, NEEDS_PERMISSION)


def _one(c: httpx.Client, repo: str, skipped: Skipped) -> dict[str, Any] | None:
    """One repo's row, or None when the token can't see the repo at all."""

    def ids(*kinds: str) -> list[str]:
        return [f"cloud.github.{kind}.{repo}" for kind in kinds]

    info = skipped.read(repo, REPO_ACCESS, ids(*found.KINDS), partial(_repo, c, repo))
    if info is None:
        return None
    private = bool(info.get("private"))
    branch = str(info.get("default_branch") or "main")

    protection = skipped.read(
        "Branch protection",
        ADMIN,
        ids("branch_unprotected"),
        partial(_branch_protection, c, repo, branch, private),
    )
    alerts, updates = _pair(
        skipped,
        "Dependabot",
        ids("dependabot_alerts_off", "dependabot_updates_off"),
        partial(_dependabot, c, repo, private),
    )
    secrets, push = _pair(
        skipped,
        "Secret scanning",
        ids("secret_scanning_off", "push_protection_off"),
        partial(_secret_scanning, info, private),
    )
    return {
        "repo": repo,
        "private": private,
        "branch": branch,
        "parts": {
            "branch_protection": protection or NEEDS_PERMISSION,
            "dependabot_alerts": alerts,
            "dependabot_updates": updates,
            "secret_scanning": secrets,
            "push_protection": push,
            "code_scanning": _code_scanning(c, repo, private, skipped),
        },
    }


def check(token: str, repos: list[str]) -> tuple[list[FindingIn], dict[str, Any]]:
    skipped = Skipped()
    rows: list[dict[str, Any]] = []
    with client(token) as c:
        for repo in repos:
            row = _one(c, repo, skipped) if REPO_RE.match(repo) else None
            if row is not None:
                rows.append(row)
    findings = [f for row in rows for f in found.for_repo(row)]
    return findings, {"repos": rows, "skipped": skipped.as_data()}
