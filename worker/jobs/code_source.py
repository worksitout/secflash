"""Where the code scan's files come from. The scan itself (worker.jobs.code_scan) only knows a
Source: it asks for the files in a folder, for the secret scan that fits them, and tells it when
the scan is saved. Three exist: the app's GitHub repo, cloned (code_github.GitHubSource); a repo
on GitLab or Bitbucket, its archive of one commit downloaded and unpacked
(code_archive.ArchiveSource); and a repo zip a person uploaded, unpacked
(code_upload.UploadSource). The last two have no git history.

Uses: core.findings, app.models.
Used by: worker.jobs (code_scan, code_github, code_archive, code_upload).
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.models import App
from core.findings import FindingIn
from worker.jobs.base import JobContext

SecretStep = tuple[list[str], Callable[[str], list[FindingIn]]]
InScope = Callable[[str], bool]  # whether a file in the tree is in the scan scope


class Source:
    # Names the code in finding locations and in stored rows: "owner/name" for a repo.
    label: str = ""
    # The repo on its host, None when the files don't come from one.
    repo: str | None = None
    branch: str = ""

    def fetch(self, dest: Path) -> tuple[Path, str]:
        """Put the files under dest. Returns the folder to read and what names this exact
        copy (the commit)."""
        raise NotImplementedError

    def secret_step(
        self,
        root: Path,
        left_out: dict[str, int],
        in_scope: InScope | None = None,
        validate: bool = False,
    ) -> SecretStep:
        """The key scanner's command for these files (worker.jobs.secret_tool) and what reads
        its report. left_out gets a count per reason of the matches judged not to be secrets
        (worker.jobs.secret_triage). in_scope lets a source that groups a key's places leave out
        the ones out of scope. validate: the command also asks each key's service whether the
        key still works, and the findings say what it answered."""
        raise NotImplementedError

    def tidy(self, findings: list[FindingIn]) -> list[FindingIn]:
        """A last pass over the findings before they are saved."""
        return findings

    def result(self, ref: str) -> dict[str, Any]:
        """What the stored result says about where the files came from."""
        return {"repo": self.repo, "branch": self.branch, "commit": ref}

    def saved(self, ctx: JobContext, app: App, ref: str) -> None:
        """Called once the scan's findings are saved."""
