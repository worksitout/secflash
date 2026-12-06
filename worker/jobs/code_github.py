"""The app's GitHub repo as a code scan's source of files: checked with GitHub before anything is
cloned (an empty repo, a missing branch or one over MAX_REPO_KB ends the job with a plain reason),
then one branch cloned in full, since the key scanner reads the history. The token goes to git
through environment config, never in the command line or a URL.
Uses: subprocess (git), app.services.github, worker.jobs (code_source, code_secrets).
Used by: worker.jobs.code_scan (repo_source, run_tool's TIMEOUT), worker.jobs.change_review
(clone, git_env, TIMEOUT, MAX_REPO_KB).
"""

import base64
import os
import shutil
import subprocess  # noqa: S404 (fixed binaries and arguments, no shell)
from pathlib import Path

from app.models import App
from app.services.github import GitHubError, branch_state, check_repo, token
from worker.jobs.base import JobContext, JobSkipped
from worker.jobs.code_secrets import gitleaks_cmd, gitleaks_step
from worker.jobs.code_source import InScope, SecretStep, Source

MAX_REPO_KB = 500_000
TIMEOUT = 600
EMPTY_REPO = "This repo is empty: nothing to scan. Link the repo that holds the site's code."


def missing_branch(repo: str, branch: str) -> str:
    return f"{repo} has no branch {branch}. Pick the branch to scan in App settings → Repo."


def clone_url(repo: str) -> str:
    return f"https://github.com/{repo}.git"


def git_env(tok: str) -> dict[str, str]:
    basic = base64.b64encode(f"x-access-token:{tok}".encode()).decode()
    return {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
    }


def clone(repo: str, branch: str, dest: Path, tok: str) -> str:
    """Full clone of one branch (gitleaks needs the history). Returns the commit scanned."""
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is not installed in the worker")
    cmd = [git, "clone", "--quiet", "--single-branch", "--branch", branch, clone_url(repo)]
    proc = subprocess.run(  # noqa: S603
        [*cmd, str(dest)],
        env=git_env(tok),
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip()
        # A repo emptied or a branch deleted since the API check: plain words, no retry.
        if "empty repository" in err:
            raise JobSkipped(EMPTY_REPO)
        if "not found in upstream" in err:
            raise JobSkipped(missing_branch(repo, branch))
        # git's own message names the branch or the problem; it never contains the header.
        raise RuntimeError(f"git clone failed: {err[-300:]}")
    head = subprocess.run(  # noqa: S603
        [git, "-C", str(dest), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    )
    return head.stdout.strip()


class GitHubSource(Source):
    """The app's GitHub repo: one branch, cloned in full (gitleaks reads the history)."""

    def __init__(self, repo: str, branch: str, tok: str) -> None:
        self.label = self.repo = repo
        self.branch = branch
        self.tok = tok

    def fetch(self, dest: Path) -> tuple[Path, str]:
        return dest, clone(self.label, self.branch, dest, self.tok)

    def secret_step(
        self,
        root: Path,
        left_out: dict[str, int],
        in_scope: InScope | None = None,
        validate: bool = False,
    ) -> SecretStep:
        # Every place is kept (cap=None) until the scan has matched them against stored rows.
        return (
            gitleaks_cmd(str(root), validate=validate),
            gitleaks_step(self.label, root, left_out, in_scope, None, validate),
        )

    def saved(self, ctx: JobContext, app: App, ref: str) -> None:
        app.repo_last_sha = ref


def github_source(ctx: JobContext) -> GitHubSource:
    """The app's repo and branch, checked with GitHub before anything is cloned."""
    app = ctx.app
    if not app.repo:
        raise JobSkipped("no repo connected (App settings)")
    try:
        tok = token(ctx.db)
        info = check_repo(tok, app.repo)
    except GitHubError as exc:
        raise JobSkipped(str(exc)) from exc
    if info["size_kb"] > MAX_REPO_KB:
        raise JobSkipped(f"repo is over {MAX_REPO_KB // 1000} MB; code scans skip it")
    branch = app.repo_branch or info["default_branch"]
    # An empty repo still names a default branch, and cloning it fails: say so before cloning.
    try:
        state = branch_state(tok, app.repo, branch)
    except GitHubError as exc:
        raise JobSkipped(str(exc)) from exc
    if state == "empty":
        raise JobSkipped(EMPTY_REPO)
    if state == "missing":
        raise JobSkipped(missing_branch(app.repo, branch))
    return GitHubSource(app.repo, branch, tok)
