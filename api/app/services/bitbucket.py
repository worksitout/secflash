"""Bitbucket Cloud access with the owner's read-only API token (Integrations → Bitbucket): the
repos of one workspace, one repo, a branch's newest commit, and a zip archive of the code at a
commit. GET only; nothing is ever written to Bitbucket. The token travels only in the
Authorization header (Basic, with the Atlassian account's email, the form Atlassian documents
for API tokens), and errors never contain it. Fixed hosts (api.bitbucket.org and bitbucket.org),
no redirects, through the same guarded client as GitLab.

Bitbucket lists repos per workspace only (its cross-workspace listing was retired in 2026), so
the card asks for the workspace. Token scopes: read:repository:bitbucket and
read:workspace:bitbucket.

Uses: app.services (repo_http, settings), core.repo_hosts.
Used by: app.services.repo_hosts.
"""

import base64
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy.orm import Session

from app.services import repo_http
from app.services.settings import get_setting
from core.repo_hosts import BITBUCKET, RepoError, RepoHost, RepoHostInvalid, host

NAME = "Bitbucket"
API = "https://api.bitbucket.org/2.0"
NOT_CONNECTED = "Connect Bitbucket first: Integrations → Bitbucket."
WORKSPACE_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}")
SCOPES = "read:repository:bitbucket and read:workspace:bitbucket"
# Atlassian's bug tracker lists the archive download as refusing API tokens for some accounts
# (BCLOUD-23783), while its own guide documents it. Say which it is when it happens.
ARCHIVE_HINT = (
    " The token reads the repo, but Bitbucket refused it for the archive download: check it "
    "has read:repository:bitbucket. If it does, this is Bitbucket's open bug BCLOUD-23783."
)


def clean_workspace(value: str) -> str:
    """The workspace's ID as it stands in its address (bitbucket.org/<workspace>)."""
    slug = value.strip().removeprefix("https://bitbucket.org/").strip("/")
    if not WORKSPACE_RE.fullmatch(slug) or slug in (".", ".."):
        raise RepoHostInvalid("A Bitbucket workspace is the name in its address: acme.")
    return slug


class Bitbucket:
    """The calls the repo picker, the code scan and the commit poll make, for one saved token."""

    def __init__(self, email: str, token: str, workspace: str) -> None:
        self.host: RepoHost = host(BITBUCKET)
        self.workspace = workspace
        basic = base64.b64encode(f"{email}:{token}".encode()).decode()
        self._headers = {"Authorization": f"Basic {basic}", "Accept": "application/json"}

    def _client(self, timeout: float = repo_http.TIMEOUT) -> httpx.Client:
        return repo_http.client([API, self.host.web], self._headers, timeout=timeout)

    def _repo(self, repo: str) -> str:
        return f"{API}/repositories/{quote(repo, safe='/')}"

    def list_repos(self, limit: int = 300) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        url: str | None = f"{API}/repositories/{quote(self.workspace, safe='')}"
        params: dict[str, Any] = {"pagelen": 100, "role": "member", "sort": "-updated_on"}
        with self._client() as c:
            while url and len(out) < limit:
                r = repo_http.get(c, url, NAME, **params)
                if r.status_code == 403:
                    raise RepoError(f"The token lacks a scope. It needs {SCOPES}.")
                if r.status_code == 404:
                    raise RepoError(
                        f"Bitbucket has no workspace {self.workspace} that the token can see."
                    )
                if r.status_code != 200:
                    raise RepoError(f"Bitbucket answered {r.status_code} when listing repos.")
                rows, following = repo_http.read(r, NAME, self._page)
                out += rows
                # The next page is a full address: followed only when it is Bitbucket's own API.
                url = following if following.startswith(f"{API}/repositories/") else None
                params = {}  # the next address carries its own
        return out[:limit]

    def _page(self, data: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
        return [self._row(x) for x in data.get("values") or []], str(data.get("next") or "")

    def _row(self, x: dict[str, Any]) -> dict[str, Any]:
        main = x.get("mainbranch") or {}
        return {
            "host": BITBUCKET,
            "full_name": str(x["full_name"]),
            "default_branch": str(main.get("name") or "main"),
            "private": bool(x.get("is_private")),
            "homepage": str(x.get("website") or "")[:500],
            "empty": not main,  # nothing pushed yet: Bitbucket names no main branch
        }

    def check_repo(self, repo: str) -> dict[str, Any]:
        try:
            repo = self.host.clean(repo)
        except RepoHostInvalid as exc:
            raise RepoError(str(exc)) from exc
        with self._client() as c:
            r = repo_http.get(c, self._repo(repo), NAME)
        if r.status_code in (403, 404):
            raise RepoError(
                f"The token can't see {repo}. Its account must have access to the repo, and the "
                "token needs read:repository:bitbucket."
            )
        if r.status_code != 200:
            raise RepoError(f"Bitbucket answered {r.status_code} for {repo}.")
        return repo_http.read(r, NAME, self._row)

    def branch_sha(self, repo: str, branch: str) -> str | None:
        """The branch's newest commit, or None when the repo has no such branch."""
        url = f"{self._repo(repo)}/refs/branches/{quote(branch, safe='')}"
        with self._client() as c:
            r = repo_http.get(c, url, NAME)
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise RepoError(f"Bitbucket answered {r.status_code} for {repo}@{branch}.")
        return repo_http.read(r, NAME, lambda doc: str(doc["target"]["hash"]))

    def download(self, repo: str, sha: str, dest: Path, max_bytes: int) -> int:
        """The code at `sha` as a zip in `dest`, from the repo's own download address."""
        if not re.fullmatch(r"[0-9a-f]{7,64}", sha):
            raise RepoError(f"Bitbucket named a commit that isn't one for {repo}.")
        url = f"{self.host.web}/{quote(repo, safe='/')}/get/{sha}.zip"
        with self._client(repo_http.DOWNLOAD_TIMEOUT) as c:
            try:
                return repo_http.download(c, url, dest, max_bytes, NAME, repo, ARCHIVE_HINT)
            except RepoError as exc:
                if "isn't valid or has expired" in str(exc):
                    # The same token just read the repo over the API: it is the download.
                    raise RepoError(
                        f"Bitbucket didn't let the token download {repo}.{ARCHIVE_HINT}"
                    ) from exc
                raise


def connect(db: Session) -> Bitbucket:
    token = get_setting(db, "bitbucket_token")
    email = get_setting(db, "bitbucket_email")
    workspace = get_setting(db, "bitbucket_workspace")
    if not token:
        raise RepoError(NOT_CONNECTED)
    if not email or not workspace:
        raise RepoError("Bitbucket needs the account's email and the workspace too: Integrations.")
    try:
        return Bitbucket(email, token, clean_workspace(workspace))
    except RepoHostInvalid as exc:
        raise RepoError(str(exc)) from exc
