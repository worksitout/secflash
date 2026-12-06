"""Runs match.py as a separate program under time limits, so a data-file pattern that goes slow on
a repo's file can't hold up the scan: a file that takes longer than FILE_SECONDS is given up on
and the program is started again for the files after it; all runs together get BUDGET seconds.
What was given up on, or never reached, is returned as not read. Nothing here raises for a slow
or broken run: the code scan goes on without this check's answer for those files.
Uses: subprocess, match.py (as a program). Used by: worker.jobs.code_libs.
"""

import json
import os
import subprocess  # noqa: S404 (our own script, fixed arguments, no shell)
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MATCH = Path(__file__).with_name("match.py")
FILE_SECONDS = 5.0  # one file
START_SECONDS = 30.0  # loading the data file and its patterns
BUDGET = 120.0  # every run together
MAX_SLOW = 5  # slow files before the rest is left unread
POLL = 0.1


@dataclass
class Guarded:
    seen: dict[str, list[dict[str, Any]]] = field(default_factory=dict)  # file -> what matched
    unread: set[str] = field(default_factory=set)  # slow, unreadable or never reached
    slow: set[str] = field(default_factory=set)
    stopped: str = ""  # "", "time cap", "slow files" or "failed"


def command() -> list[str]:
    """-I: no PYTHON* settings, no user site folder and no script folder on the path."""
    return [sys.executable, "-I", str(MATCH)]


def _env() -> dict[str, str]:
    return {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}


def _progress(path: Path) -> tuple[dict[str, dict[str, Any]], str | None, bool]:
    """(finished files, the file being read now, whether the patterns are loaded)."""
    done: dict[str, dict[str, Any]] = {}
    current: str | None = None
    ready = False
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return done, current, ready
    for line in text[: text.rfind("\n") + 1].splitlines():  # whole lines only
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if "start" in row:
            current = str(row["start"])
        elif "done" in row:
            done[str(row["done"])] = row
            current = None
        elif row.get("ready"):
            ready = True
    return done, current, ready


def _once(
    root: Path, files: list[tuple[str, bool]], work: Path, deadline: float
) -> tuple[dict[str, dict[str, Any]], str, str | None]:
    """One run over files: (finished files, how it ended, the file it was stuck on). Ends "ok",
    "slow" (with the file), "time cap" or "failed"."""
    job, out = work / "job.json", work / "progress.jsonl"
    job.write_text(json.dumps({"root": str(root), "files": files}), encoding="utf-8")
    out.write_text("", encoding="utf-8")
    proc = subprocess.Popen(  # noqa: S603
        [*command(), str(job), str(out)],
        cwd=work,
        env=_env(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    last: tuple[str | None, bool] = (None, False)
    since = time.monotonic()
    try:
        while True:
            try:
                code: int | None = proc.wait(timeout=POLL)
            except subprocess.TimeoutExpired:
                code = None
            done, current, ready = _progress(out)
            if code is not None:
                return done, "ok" if code == 0 else "failed", None
            now = time.monotonic()
            if (current, ready) != last:
                last, since = (current, ready), now
            if now > deadline:
                return done, "time cap", None
            if current is not None and now - since > FILE_SECONDS:
                return done, "slow", current
            if current is None and now - since > START_SECONDS:
                return done, "failed", None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def run(root: Path, files: list[tuple[str, bool]]) -> Guarded:
    """What match.py recognises in files ((path, read the content?) pairs), under the limits."""
    out = Guarded()
    todo = list(files)
    deadline = time.monotonic() + BUDGET
    with tempfile.TemporaryDirectory(prefix="secflash-libs-") as tmp:
        while todo:
            try:
                done, how, stuck = _once(root, todo, Path(tmp), deadline)
            except OSError:
                done, how, stuck = {}, "failed", None
            for rel, row in done.items():
                if row.get("unread"):
                    out.unread.add(rel)
                else:
                    out.seen[rel] = list(row.get("seen") or [])
            todo = [f for f in todo if f[0] not in done and f[0] != stuck]
            if how == "slow" and stuck is not None:
                out.slow.add(stuck)
                if len(out.slow) < MAX_SLOW:
                    continue
                how = "slow files" if todo else "ok"
            out.stopped = "" if how == "ok" else how
            break
    out.unread |= out.slow | {rel for rel, _ in todo}
    return out
