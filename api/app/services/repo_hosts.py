"""An app's repo, whichever host it is on. The host is a property of the app's repo
(apps.repo_host), never an assumption: this module gives the host's name and links for an app,
the one GitHub repo of an app when it has one (what every GitHub-only feature asks for), and a
backend with the same few calls for each host (list repos, check one, a branch's newest commit).
GitHub's calls stay in app.services.github; GitLab's are in app.services.gitlab and Bitbucket's
in app.services.bitbucket.

Uses: app.models.App, app.services (github, gitlab, settings), core.repo_hosts.
Used by: app.routes (apps, repos), app.services (app_update, integrations, github_issues,
change_reviews, repo_settings, cloud_overview), worker.scheduling (the commit poll),
worker.jobs (code_archive, code_scan, api_test, cloud.run).
"""

from pathlib import Path
from typing import Any, Protocol

from sqlalchemy.orm import Session

from app.models import App
from app.services import bitbucket, github, gitlab
from app.services.settings import is_set
from core.repo_hosts import (
    BITBUCKET,
    GITHUB,
    GITLAB,
    KEYS,
    RepoError,
    RepoHost,
    RepoHostInvalid,
    host,
)

# The secret setting that connects each host.
TOKEN_SETTING = {
    GITHUB: "github_token",
    GITLAB: "gitlab_token",
    BITBUCKET: "bitbucket_token",
}


class Backend(Protocol):
    host: RepoHost

    def list_repos(self, limit: int = 300) -> list[dict[str, Any]]: ...

    def check_repo(self, repo: str) -> dict[str, Any]:
        """full_name, default_branch, private, empty; RepoError when the token can't see it."""
        ...

    def branch_sha(self, repo: str, branch: str) -> str | None:
        """The branch's newest commit; None when the repo has no such branch."""
        ...

    def download(self, repo: str, sha: str, dest: Path, max_bytes: int) -> int:
        """The code at a commit as a zip file in dest; its size in bytes."""
        ...


class _GitHub:
    """GitHub behind the same calls. Its code is cloned (worker.jobs.code_github), not
    downloaded."""

    host = host(GITHUB)

    def __init__(self, token: str) -> None:
        self.token = token

    def list_repos(self, limit: int = 300) -> list[dict[str, Any]]:
        return [{"host": GITHUB, **r} for r in github.list_repos(self.token, limit)]

    def check_repo(self, repo: str) -> dict[str, Any]:
        found = github.check_repo(self.token, repo)
        return {"host": GITHUB, "empty": False, **found}

    def branch_sha(self, repo: str, branch: str) -> str | None:
        return github.head_sha(self.token, repo, branch)

    def download(self, repo: str, sha: str, dest: Path, max_bytes: int) -> int:
        raise RepoError("GitHub repos are cloned, not downloaded.")


def host_key(app: App) -> str:
    return app.repo_host if app.repo_host in KEYS else GITHUB


def host_of(db: Session, key: str | None) -> RepoHost:
    """The host with its web address: for GitLab the saved one (gitlab.com when none is)."""
    if key != GITLAB:
        return host(key)
    try:
        return host(GITLAB, gitlab.web_address(db))
    except RepoError:
        return host(GITLAB)


def github_repo(app: App) -> str | None:
    """The app's repo when it is on GitHub, else None: what GitHub-only features (issues in the
    linked repo, pull request reviews, the push webhook, repo settings, the API file) go by."""
    return app.repo if app.repo and host_key(app) == GITHUB else None


def repo_url(db: Session, app: App) -> str | None:
    """The repo's page on its host, for links in the dashboard."""
    return host_of(db, host_key(app)).repo_url(app.repo) if app.repo else None


def connected(db: Session, key: str) -> bool:
    return is_set(db, TOKEN_SETTING[key]) if key in TOKEN_SETTING else False


def backend(db: Session, key: str) -> Backend:
    """The calls for one host with its saved token; RepoError when it isn't connected."""
    if key == GITLAB:
        return gitlab.connect(db)
    if key == BITBUCKET:
        return bitbucket.connect(db)
    if key == GITHUB:
        return _GitHub(github.token(db))
    raise RepoError(f"Unknown repo host: {key}.")


def clean_repo(db: Session, key: str, raw: str) -> str:
    """A typed repo or link as the host writes it; RepoError when it isn't one."""
    try:
        return host_of(db, key).clean(raw)
    except RepoHostInvalid as exc:
        raise RepoError(str(exc)) from exc


def all_repos(db: Session) -> list[dict[str, Any]]:
    """What the repo picker shows: one entry per connected host with its repos, or with why
    they couldn't be listed. A host that isn't connected is listed as such, with no call."""
    out = []
    for key in TOKEN_SETTING:
        entry: dict[str, Any] = {
            "host": key,
            "name": host(key).name,
            "connected": connected(db, key),
            "error": None,
            "repos": [],
        }
        if entry["connected"]:
            try:
                entry["repos"] = backend(db, key).list_repos()
            except RepoError as exc:
                entry["error"] = str(exc)
        out.append(entry)
    return out
