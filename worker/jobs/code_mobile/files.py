"""The repo as the mobile rules see it: every path (names only) in scope, and a file's text read
the first time a rule asks for it. Symlinks are never followed, a file over the size cap or past
the read cap is not read and is listed as unread, folders of installed packages and build output
are skipped. Nothing here is run.
Uses: os, core.repo_scope, worker.jobs.repo_scan (caps, skipped folders).
Used by: worker.jobs.code_mobile and its rule modules.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from core.repo_scope import path_in_scope
from worker.jobs.repo_scan import MAX_FILE_BYTES, SKIP_DIRS, storable

MAX_PATHS = 30000
MAX_READ = 4000
SKIP = SKIP_DIRS | {
    "Pods",
    "build",
    ".gradle",
    ".dart_tool",
    ".expo",
    "DerivedData",
    "dist",
    ".idea",
    "Carthage",
    ".build",
    "SourcePackages",
    ".symlinks",
    "ephemeral",
}
SOURCE_EXTS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".dart")
_TEST = re.compile(
    r"(?i)(?:\.(?:test|spec|stories)\.|/__tests__/|/__mocks__/|(?:^|/)tests?/|(?:^|/)test_driver/"
    r"|/e2e/|/mocks?/|(?:^|/)scripts?/|(?:^|/)docs?/|(?:^|/)examples?/)"
)


def is_test(rel: str) -> bool:
    return bool(_TEST.search(rel))


def base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


@dataclass
class Repo:
    root: Path
    paths: list[str] = field(default_factory=list)
    unread: set[str] = field(default_factory=set)
    _text: dict[str, str | None] = field(default_factory=dict)

    def read(self, rel: str) -> str | None:
        """The text of a repo file, or None (and noted as unread) when it can't be read."""
        if rel in self._text:
            return self._text[rel]
        path = self.root / rel
        text: str | None = None
        try:
            ok = not path.is_symlink() and path.is_file() and path.stat().st_size <= MAX_FILE_BYTES
            if ok and sum(v is not None for v in self._text.values()) < MAX_READ:
                text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = None
        if text is None:
            self.unread.add(rel)
        self._text[rel] = text
        return text


def walk(root: Path, include: list[str], exclude: list[str]) -> Repo:
    repo = Repo(root)
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(names):
            rel = (Path(folder) / name).relative_to(root).as_posix()
            if len(repo.paths) >= MAX_PATHS:
                return repo
            if storable(rel) and path_in_scope(rel, include, exclude):
                repo.paths.append(rel)
    return repo
