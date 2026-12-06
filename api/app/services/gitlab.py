"""GitLab access with the owner's read-only token (Integrations → GitLab), on gitlab.com or a
self-hosted address: the projects the token's user is a member of, one project, a branch's
newest commit, and a zip archive of the code at a commit. GET only; nothing is ever written to
GitLab. The token only travels in the PRIVATE-TOKEN header, and errors never contain it. Every
request goes through the SSRF guard (app.services.repo_http), since the address is typed by a
person.

Token scopes: read_api (lists projects and branches) and read_repository (the archive).

Uses: app.services (repo_http, settings), core.repo_hosts.
Used by: app.services.repo_hosts.
"""

from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.orm import Session

from app.services import repo_http
from app.services.settings import get_setting
from core.repo_hosts import GITLAB, RepoError, RepoHost, RepoHostInvalid, clean_gitlab_url, host

NAME = "GitLab"
NOT_CONNECTED = "Connect GitLab first: Integrations → GitLab."


class GitLab:
    """The calls the repo picker, the code scan and the commit poll make, for one saved token."""

    def __init__(self, web: str, token: str) -> None:
        self.host: RepoHost = host(GITLAB, web)
        self.api = f"{self.host.web}/api/v4"
        self._headers = {"PRIVATE-TOKEN": token}

    def _client(self, timeout: float = repo_http.TIMEOUT) -> httpx.Client:
        return repo_http.client([self.api], self._headers, timeout=timeout)

    def _project(self, repo: str) -> str:
        return f"{self.api}/projects/{quote(repo, safe='')}"

    def user(self) -> str:
        """The token's user name: the Test button's proof that the token works."""
        with self._client() as c:
            r = repo_http.get(c, f"{self.api}/user", NAME)
        if r.status_code == 403:
            raise RepoError("The token lacks the read_api scope. Make a new one with it.")
        if r.status_code != 200:
            raise RepoError(f"GitLab answered {r.status_code}. Is this a GitLab address?")
        return repo_http.read(r, NAME, lambda doc: str(doc.get("username") or ""))

    def list_repos(self, limit: int = 300) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        page = "1"
        with self._client() as c:
            while page and len(out) < limit:
                r = repo_http.get(
                    c,
                    f"{self.api}/projects",
                    NAME,
                    membership="true",
                    archived="false",
                    order_by="last_activity_at",
                    per_page=100,
                    page=page,
                )
                if r.status_code == 403:
                    raise RepoError("The token lacks the read_api scope. Make a new one with it.")
                if r.status_code != 200:
                    raise RepoError(f"GitLab answered {r.status_code} when listing projects.")
                out += repo_http.read(r, NAME, lambda doc: [self._row(x) for x in doc])
                page = r.headers.get("x-next-page", "")
        return out[:limit]

    def _row(self, x: dict[str, Any]) -> dict[str, Any]:
        return {
            "host": GITLAB,
            "full_name": str(x["path_with_namespace"]),
            "default_branch": str(x.get("default_branch") or "main"),
            "private": x.get("visibility") != "public",
            "homepage": "",  # GitLab projects have no website field
            "empty": bool(x.get("empty_repo")),
        }

    def check_repo(self, repo: str) -> dict[str, Any]:
        try:
            repo = self.host.clean(repo)
        except RepoHostInvalid as exc:
            raise RepoError(str(exc)) from exc
        with self._client() as c:
            r = repo_http.get(c, self._project(repo), NAME)
        if r.status_code in (403, 404):
            raise RepoError(
                f"The token can't see {repo}. Its user must be a member of the project, and the "
                "token needs read_api."
            )
        if r.status_code != 200:
            raise RepoError(f"GitLab answered {r.status_code} for {repo}.")
        return repo_http.read(r, NAME, self._row)

    def branch_sha(self, repo: str, branch: str) -> str | None:
        """The branch's newest commit, or None when the project has no such branch."""
        url = f"{self._project(repo)}/repository/branches/{quote(branch, safe='')}"
        with self._client() as c:
            r = repo_http.get(c, url, NAME)
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise RepoError(f"GitLab answered {r.status_code} for {repo}@{branch}.")
        return repo_http.read(r, NAME, lambda doc: str(doc["commit"]["id"]))

    def download(self, repo: str, sha: str, dest: Path, max_bytes: int) -> int:
        """The code at `sha` as a zip in `dest` (LFS files left as pointers)."""
        url = f"{self._project(repo)}/repository/archive.zip"
        with self._client(repo_http.DOWNLOAD_TIMEOUT) as c:
            return repo_http.download(
                c,
                url,
                dest,
                max_bytes,
                NAME,
                repo,
                " It needs the read_repository scope.",
                sha=sha,
                include_lfs_blobs="false",
            )


def web_address(db: Session) -> str:
    """The saved GitLab address, checked again; gitlab.com when none is saved."""
    saved = get_setting(db, "gitlab_url")
    if not saved:
        return host(GITLAB).web
    try:
        return clean_gitlab_url(saved)
    except RepoHostInvalid as exc:
        raise RepoError(str(exc)) from exc


def connect(db: Session) -> GitLab:
    token = get_setting(db, "gitlab_token")
    if not token:
        raise RepoError(NOT_CONNECTED)
    return GitLab(web_address(db), token)
