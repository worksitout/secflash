"""The code scan's files from a repo on GitLab or Bitbucket: the host's zip archive of one commit,
downloaded through the SSRF guard with a size cap and unpacked by the same code as an uploaded
zip (worker.jobs.uploads.unpack: never run, no symlinks followed, zip bombs refused). The scanners
then read the tree like any clone. An archive has no git history, so:
- the key scanner reads the files as they are (`dir`, as for an upload); a key deleted in an
  earlier commit can't be seen, and the result says so;
- the file links scanners write in GitHub's shape are turned into the host's (core.repo_hosts);
- the commit scanned is recorded, so the commit poll works as for GitHub.

Uses: app.services.repo_hosts, core.repo_hosts, core.uploads, worker.jobs (code_source,
code_upload, uploads.unpack). Used by: worker.jobs.code_scan.
"""

import json
from pathlib import Path
from typing import Any

from app.models import App
from app.services.repo_hosts import Backend, backend, host_key
from core.findings import FindingIn
from core.repo_hosts import RepoError, rehost
from core.uploads import UploadRefused
from worker.jobs.base import JobContext, JobSkipped
from worker.jobs.code_source import InScope, SecretStep, Source
from worker.jobs.code_upload import gitleaks_dir_cmd, secret_findings
from worker.jobs.uploads.unpack import Unpacked, unpack

MAX_ARCHIVE_BYTES = 500_000_000
EMPTY_REPO = "This repo is empty: nothing to scan. Link the repo that holds the site's code."
NO_HISTORY = (
    "The code was read from the host's archive of one commit, which has no git history: keys "
    "deleted in earlier commits can't be seen."
)
LEAK_SUMMARY = (
    "It is in this file at the commit scanned. The archive has no git history, so we can't say "
    "whether it was also committed earlier."
)


class ArchiveSource(Source):
    """A repo on a host whose code comes as an archive: one branch at one commit."""

    def __init__(self, host: Backend, repo: str, branch: str, sha: str) -> None:
        self.host = host
        self.label = self.repo = repo
        self.branch = branch
        self.sha = sha
        self.tree: Unpacked | None = None

    def fetch(self, dest: Path) -> tuple[Path, str]:
        dest.parent.mkdir(parents=True, exist_ok=True)
        archive = dest.parent / "archive.zip"
        try:
            self.host.download(self.label, self.sha, archive, MAX_ARCHIVE_BYTES)
            self.tree = unpack(archive, dest, single_top=True)
        except (RepoError, UploadRefused) as exc:
            raise JobSkipped(str(exc)) from exc
        finally:
            archive.unlink(missing_ok=True)
        return self.tree.root, self.sha

    def secret_step(
        self,
        root: Path,
        left_out: dict[str, int],
        in_scope: InScope | None = None,
        validate: bool = False,
    ) -> SecretStep:
        return (
            gitleaks_dir_cmd(str(root), validate),
            lambda raw: secret_findings(
                json.loads(raw or "[]"),
                self.label,
                root,
                left_out,
                LEAK_SUMMARY,
                in_scope,
                validate,
            ),
        )

    def tidy(self, findings: list[FindingIn]) -> list[FindingIn]:
        to = self.host.host
        return [
            f.model_copy(update={"evidence": rehost(f.evidence, self.label, to)}) for f in findings
        ]

    def result(self, ref: str) -> dict[str, Any]:
        info: dict[str, Any] = {"history": False, "note": NO_HISTORY}
        if self.tree is not None:
            info |= {
                "files": self.tree.files,
                "bytes": self.tree.bytes,
                "left_out": self.tree.notes(),
            }
        return {
            "repo": self.repo,
            "host": self.host.host.key,
            "branch": self.branch,
            "commit": ref,
            "archive": info,
        }

    def saved(self, ctx: JobContext, app: App, ref: str) -> None:
        app.repo_last_sha = ref


def archive_source(ctx: JobContext) -> ArchiveSource:
    """The app's repo and branch on its host, checked there before anything is downloaded."""
    app = ctx.app
    repo = app.repo or ""
    try:
        host = backend(ctx.db, host_key(app))
        info = host.check_repo(repo)
        if info["empty"]:
            raise JobSkipped(EMPTY_REPO)
        branch = app.repo_branch or info["default_branch"]
        sha = host.branch_sha(repo, branch)
    except RepoError as exc:
        raise JobSkipped(str(exc)) from exc
    if sha is None:
        raise JobSkipped(
            f"{repo} has no branch {branch}. Pick the branch to scan in App settings → Repo."
        )
    return ArchiveSource(host, repo, branch, sha)
