"""Reads a pull request's change with git, in the clone the code scan makes: fetch the head commit
(refs/pull/N/head, which also covers a fork), find where it left the base branch, check the head
out, list the lines it added or changed per file, and put the base's files in a second folder.
Only git runs: nothing from the repo is executed, and file contents are never kept.

Uses: subprocess (git), worker.jobs.code_github (git_env). Used by: worker.jobs.change_review.run.
"""

import re
import shutil
import subprocess  # noqa: S404 (fixed binary and arguments, no shell)
from dataclasses import dataclass
from pathlib import Path

from worker.jobs.code_github import TIMEOUT, git_env

MAX_FILES = 3000  # changed files read; a bigger change is cut off and says so
_HUNK = re.compile(rb"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_NEW_FILE = b"+++ b/"


@dataclass
class Change:
    base: str  # the commit the pull request left the base branch at
    head: str
    # File at the head commit -> the line numbers the change added or changed.
    lines: dict[str, set[int]]
    cut: bool = False  # more than MAX_FILES files changed


def _git(repo_dir: Path, *args: str, env: dict[str, str] | None = None) -> str:
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is not installed in the worker")
    proc = subprocess.run(  # noqa: S603
        [git, "-C", str(repo_dir), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=False,
    )
    if proc.returncode != 0:
        # git's own message names the ref or the problem; it never contains the token.
        raise RuntimeError(f"git {args[0]} failed: {proc.stderr.strip()[-300:]}")
    return proc.stdout.strip()


def fetch_head(repo_dir: Path, number: int, tok: str) -> str:
    """Fetch the pull request's newest commit into the clone. Returns its sha."""
    _git(repo_dir, "fetch", "--quiet", "origin", f"refs/pull/{int(number)}/head", env=git_env(tok))
    return _git(repo_dir, "rev-parse", "FETCH_HEAD")


def changed_lines(repo_dir: Path, base: str, head: str) -> tuple[dict[str, set[int]], bool]:
    """(file -> lines added or changed between base and head, whether the list was cut). Read as
    a stream of the diff's headers; the changed text itself is skipped by counting each hunk's
    lines, so a line of code that looks like a header can't pass for one."""
    git = shutil.which("git")
    if git is None:
        raise RuntimeError("git is not installed in the worker")
    cmd = [
        git, "-C", str(repo_dir), "-c", "core.quotePath=false", "diff", "--unified=0",
        "--no-color", "--no-ext-diff", "--no-textconv", "--find-renames", "--diff-filter=AMR",
        "--src-prefix=a/", "--dst-prefix=b/", base, head,
    ]  # fmt: skip
    out: dict[str, set[int]] = {}
    current: set[int] | None = None
    body = 0  # lines of the current hunk still to skip
    with subprocess.Popen(  # noqa: S603
        cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    ) as proc:
        assert proc.stdout is not None
        for raw in proc.stdout:
            if body and raw[:1] in (b"+", b"-"):
                body -= 1
                continue
            if raw.startswith(_NEW_FILE):
                if len(out) >= MAX_FILES:
                    proc.kill()
                    return out, True
                # git ends a name that has a space in it with a tab.
                name = raw[len(_NEW_FILE) :].rstrip(b"\r\n").rstrip(b"\t")
                current = out.setdefault(name.decode("utf-8", "replace"), set())
                continue
            m = _HUNK.match(raw)
            if m is None:
                continue
            removed = int(m.group(1) or 1)
            start, added = int(m.group(2)), int(m.group(3) or 1)
            body = removed + added
            if current is not None:
                current.update(range(start, start + added))
    if proc.returncode != 0:
        raise RuntimeError(f"git diff exited {proc.returncode}")
    return out, False


def read(repo_dir: Path, head: str, base_dir: Path) -> Change:
    """The change between where `head` left the cloned branch and `head`, with `head` checked out
    in the clone and the base's files in base_dir."""
    base = _git(repo_dir, "merge-base", "HEAD", head)
    _git(repo_dir, "checkout", "--quiet", "--detach", head)
    _git(repo_dir, "worktree", "add", "--quiet", "--detach", str(base_dir), base)
    lines, cut = changed_lines(repo_dir, base, head)
    return Change(base=base, head=head, lines=lines, cut=cut)
