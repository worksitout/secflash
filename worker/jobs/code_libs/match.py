"""Recognising a JavaScript library and its version in a file, with the retire.js data file's
patterns (file name, folder in the path, content). Run as its own program by guard.py, because
the patterns are regexes from a data file and the files come from a repo we don't trust: a
pattern that goes slow on some text is stopped from outside. It reads at most READ_BYTES of a
file and writes one line when it starts a file and one when it is done.
Standard library only, and retire.py is loaded by its file path: importing the worker package
would load the whole worker for a job that needs two modules.
Uses: worker/jobs/security/retire.py (the loader and the data file). Used by: guard.py, as a
program; tests.
"""

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

READ_BYTES = 300_000  # of each file; a library says what it is near the top
MAX_VERSION = 40
SKIP = frozenset({"retire-example"})  # the data file's own sample entry


def load_retire() -> Any:
    """worker.jobs.security.retire, without importing the worker package around it."""
    path = Path(__file__).resolve().parents[1] / "security" / "retire.py"
    spec = importlib.util.spec_from_file_location("secflash_retire", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("retire.py not found")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recognise(repo: dict[str, Any], rel: str, text: str | None) -> list[dict[str, Any]]:
    """Every (library, version) a pattern finds for this file: how it was found ("filecontent",
    "filename" or "uri", the path) and, for content, how far into the file. text None: the file's
    content is not looked at, only its name and path."""
    name = rel.rsplit("/", 1)[-1]
    seen: list[dict[str, Any]] = []
    for library, comp in repo.items():
        if library in SKIP:
            continue
        for how, target in (("filecontent", text), ("filename", name), ("uri", "/" + rel)):
            if target is None:
                continue
            for rx in comp["extractors"][how]:
                m = rx.search(target)
                if m and m.groups() and m.group(1):
                    seen.append(
                        {
                            "library": library,
                            "version": m.group(1)[:MAX_VERSION],
                            "how": how,
                            "at": m.start(),
                        }
                    )
                    break
    return seen


def main(argv: list[str]) -> int:
    """argv: the job file ({"root": ..., "files": [[path, read the content?], ...]}) and the file
    to write progress to."""
    job = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    root = Path(job["root"])
    repo = load_retire().load_repo()
    with Path(argv[1]).open("a", encoding="utf-8") as out:

        def say(row: dict[str, Any]) -> None:
            out.write(json.dumps(row) + "\n")
            out.flush()

        say({"ready": True})
        for rel, content in job["files"]:
            say({"start": rel})
            text: str | None = None
            path = root / rel
            if content and not path.is_symlink():
                try:
                    with path.open("rb") as fh:
                        text = fh.read(READ_BYTES).decode("utf-8", errors="replace")
                except OSError:
                    say({"done": rel, "seen": [], "unread": True})
                    continue
            say({"done": rel, "seen": recognise(repo, rel, text)})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
