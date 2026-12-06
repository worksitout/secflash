"""GitHub access with the owner's fine-grained token (Integrations): list the repos it
can read, check one repo (and whether it is private), check that a branch exists (or the repo is
empty), read a branch's latest commit, download one file. Read-only API calls here; the optional
GitHub issues sync writes issues through the same client (worker.jobs.github_issues). The token
only ever travels in the Authorization header, and errors never contain it.

Uses: httpx, app.services.settings, worker.jobs (http_errors, trackers.base).
Used by: app.routes.github, app.services (app_update, integrations, github_issues),
worker.jobs (code_github, api_test, github_issues), app.mcptools.apps.
"""

import re
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.orm import Session

from app.services.settings import get_setting
from core.repo_hosts import RepoError
from worker.jobs.http_errors import http_error_text
from worker.jobs.trackers.base import TrackerError

API = "https://api.github.com"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")


class GitHubError(TrackerError, RepoError):
    """A plain sentence for the person: what went wrong with GitHub."""


def token(db: Session) -> str:
    t = get_setting(db, "github_token")
    if not t:
        raise GitHubError("Connect GitHub first: Integrations → GitHub.")
    return t


def client(tok: str) -> httpx.Client:
    return httpx.Client(
        base_url=API,
        timeout=20,
        headers={
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "SecFlash (self-hosted)",
        },
    )


def _get(c: httpx.Client, path: str, **params: Any) -> httpx.Response:
    try:
        r = c.get(path, params=params)
    except httpx.HTTPError as exc:
        raise GitHubError(f"Could not reach GitHub ({http_error_text(exc)}).") from exc
    if r.status_code == 401:
        raise GitHubError("GitHub says the token isn't valid or has expired. Make a new one.")
    return r


def list_repos(tok: str, limit: int = 300) -> list[dict[str, Any]]:
    """Repos the token can read: full_name, default_branch, private, the repo's homepage (its
    website field on GitHub, "" when unset) and whether it is empty (nothing pushed), so the
    dashboard can suggest an app's repo and never an empty one."""
    out: list[dict[str, Any]] = []
    with client(tok) as c:
        page = 1
        while len(out) < limit:
            r = _get(c, "/user/repos", per_page=100, page=page, sort="pushed")
            if r.status_code != 200:
                raise GitHubError(f"GitHub answered {r.status_code} when listing repos.")
            rows = r.json()
            out += [
                {
                    "full_name": x["full_name"],
                    "default_branch": x.get("default_branch") or "main",
                    "private": bool(x.get("private")),
                    "homepage": str(x.get("homepage") or "")[:500],
                    # GitHub reports size 0 for a repo with nothing pushed yet.
                    "empty": int(x.get("size") or 0) == 0,
                }
                for x in rows
            ]
            if len(rows) < 100:
                break
            page += 1
    return out[:limit]


def check_repo(tok: str, repo: str) -> dict[str, Any]:
    if not REPO_RE.match(repo):
        raise GitHubError("Write the repo as owner/name, for example acme/webshop.")
    with client(tok) as c:
        r = _get(c, f"/repos/{repo}")
    if r.status_code == 404:
        raise GitHubError(
            f"The token can't see {repo}. Add it to the token's repository access on GitHub."
        )
    if r.status_code != 200:
        raise GitHubError(f"GitHub answered {r.status_code} for {repo}.")
    data = r.json()
    return {
        "full_name": data["full_name"],
        "default_branch": data.get("default_branch") or "main",
        "size_kb": int(data.get("size") or 0),
        # GitHub issues are only opened in private repos (app.services.github_issues).
        "private": bool(data.get("private")),
        "has_issues": bool(data.get("has_issues", True)),
    }


def branch_state(tok: str, repo: str, branch: str) -> str:
    """ "ok" when the branch exists; "empty" when the repo has no branches at all (a new, empty
    repo still reports a default branch); "missing" when only this branch isn't there."""
    with client(tok) as c:
        r = _get(c, f"/repos/{repo}/branches/{quote(branch, safe='')}")
        if r.status_code == 200:
            return "ok"
        if r.status_code != 404:
            raise GitHubError(f"GitHub answered {r.status_code} for {repo}@{branch}.")
        r = _get(c, f"/repos/{repo}/branches", per_page=1)
    if r.status_code == 200 and r.json() == []:
        return "empty"
    return "missing"


def head_sha(tok: str, repo: str, branch: str) -> str:
    with client(tok) as c:
        r = _get(c, f"/repos/{repo}/commits/{branch}", per_page=1)
    if r.status_code != 200:
        raise GitHubError(f"GitHub answered {r.status_code} for {repo}@{branch}.")
    return str(r.json()["sha"])


def issues_readable(tok: str, repo: str) -> bool:
    """Whether the token has the Issues permission on this repo at all: one read of its issue
    list (nothing is written). GitHub answers 403 to a token without it. Read and write look the
    same from here; a token that can only read shows at the first sync."""
    with client(tok) as c:
        r = _get(c, f"/repos/{repo}/issues", per_page=1, state="all")
    if r.status_code in (403, 404):
        return False
    if r.status_code not in (200, 410):  # 410: Issues are turned off for this repo
        raise GitHubError(f"GitHub answered {r.status_code} for {repo}'s issues.")
    return True


def safe_repo_path(path: str) -> str:
    """A file path inside a repo, as given in App settings ("docs/openapi.yaml"), checked: no
    "." or ".." parts, no backslashes or control characters. A leading slash means the repo root."""
    p = path.strip().lstrip("/")
    if (
        not p
        or len(p) > 500
        or "\\" in p
        or any(ord(ch) < 32 for ch in p)
        or any(part in ("", ".", "..") for part in p.split("/"))
    ):
        raise GitHubError(f"{path!r} isn't a file path in the repo.")
    return p


def file_bytes(tok: str, repo: str, path: str, ref: str, max_bytes: int = 5_000_000) -> bytes:
    """One file of the repo at `ref` (a branch or commit), read raw through the contents API.
    Stops downloading past max_bytes, so a huge file never fills memory."""
    if not REPO_RE.match(repo):
        raise GitHubError("Write the repo as owner/name, for example acme/webshop.")
    p = safe_repo_path(path)
    buf = bytearray()
    with client(tok) as c:
        try:
            with c.stream(
                "GET",
                f"/repos/{repo}/contents/{quote(p, safe='/')}",
                params={"ref": ref},
                headers={"Accept": "application/vnd.github.raw"},
            ) as r:
                if r.status_code == 401:
                    raise GitHubError(
                        "GitHub says the token isn't valid or has expired. Make a new one."
                    )
                if r.status_code == 404:
                    raise GitHubError(f"There is no {p} in {repo}@{ref} that the token can read.")
                if r.status_code != 200:
                    raise GitHubError(f"GitHub answered {r.status_code} for {p} in {repo}.")
                for chunk in r.iter_bytes():
                    buf += chunk
                    if len(buf) > max_bytes:
                        raise GitHubError(f"{p} is over {max_bytes // 1_000_000} MB.")
        except httpx.HTTPError as exc:
            raise GitHubError(f"Could not reach GitHub ({http_error_text(exc)}).") from exc
    return bytes(buf)
