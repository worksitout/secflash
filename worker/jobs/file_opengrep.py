"""The Opengrep part of check_file: SecFlash's own Opengrep rules (infra/code-patterns/opengrep) on
the one file a coding agent sent, as a short job on the light worker, since a tool never runs
inside an API request (rule 6). The request (app.mcptools.write_checks) asks wanted() first, with
the code scan's own language list, minified and vendored skips and prefilter, so a file no rule
could fire in queues nothing; otherwise submit() queues the job and the request waits for
result_of() at most WAIT_S seconds, then give_up(). Only one process takes the job kind (the
light worker; the main worker only where none runs), one job at a time, so this path never runs
two Opengreps at once. The run is the code scan's own (opengrep_run._one_run, data followed within
the file) under a smaller memory cap and RUN_LIMIT_S; its hits pass the same second look (refine)
and are filed and rated by check_text.pattern_rows, so codes and severities match the code scan.
The text is in the job's payload only while it waits: the worker takes it out before it runs,
and give_up() deletes a job no worker took. It is never logged; the file exists only in a
temporary folder for the run. A result holds rows of code, line and rule text, never source.
Uses: worker.queue, worker.jobs.check_text, worker.jobs.code_patterns (files, prefilter, refine,
opengrep_run, TOOL_LANGS), app.models.Job.
Used by: worker.main (run_one), worker.light (LIGHT_KINDS), app.mcptools.write_checks,
tests/test_file_opengrep.py.
"""

import shutil
import subprocess  # noqa: S404 (only for its TimeoutExpired)
import tempfile
import time
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models import Job
from worker import queue
from worker.jobs import check_text
from worker.jobs.code_patterns import TOOL_LANGS, opengrep_run, prefilter
from worker.jobs.code_patterns.files import language, minified, vendored, vendored_c
from worker.jobs.code_patterns.refine import refine

KIND = queue.FILE_OPENGREP
NAME = "SecFlash's Opengrep rules"  # in check_file's checked_by
WAIT_S = 20.0  # how long the request waits for the worker, queue time included
RUN_LIMIT_S = 15.0  # the run itself, at most; less when the request has less time left
MIN_LEFT_S = 2.0  # a job taken with less time left than this is not run: nobody waits for it
# The light worker's container has 384 MB and holds about 160 MB itself; one file with our
# rules stays far below this (measured on the server).
MEMORY_MB = 192
MAX_WAITING = 4  # jobs of this kind queued or running; past it a check doesn't queue another
OPENGREP_LANGS = frozenset(TOOL_LANGS["opengrep"])
RUN, CLEAN = "run", "clean"
ACTIVE = ("queued", "running")
FINISHED = ("done", "failed", "cancelled")


# --- In the request -------------------------------------------------------------------------


def wanted(rel: str, text: str) -> str:
    """RUN when Opengrep reads this file in the code scan and one of our rules could fire in it
    read alone; CLEAN when it reads the file but no rule could (the code scan doesn't hand it
    over either); "" when Opengrep doesn't read files like this one at all."""
    lang = language(rel)
    if lang not in OPENGREP_LANGS:
        return ""
    head = text[:4096].encode("utf-8", errors="replace")[:4096]
    if (
        minified(head)
        or (lang == "js" and vendored(head, rel))
        or (lang == "c" and vendored_c(rel))
    ):
        return ""
    return RUN if prefilter.may_match(text, prefilter.language_of(rel)) else CLEAN


def submit(db: Session, rel: str, text: str) -> int | None:
    """Queue the run; None when MAX_WAITING are already waiting (the worker is busy)."""
    waiting = db.scalar(
        select(func.count()).select_from(Job).where(Job.kind == KIND, Job.status.in_(ACTIVE))
    )
    if (waiting or 0) >= MAX_WAITING:
        return None
    payload = {"path": rel, "text": text, "until": time.time() + WAIT_S}
    return queue.enqueue(db, KIND, payload, max_attempts=1).id


def result_of(db: Session, job_id: int) -> dict[str, Any] | None:
    """The finished job's result, the job deleted; None while it waits or runs."""
    job = db.get(Job, job_id)
    if job is None:
        return {"ran": False, "why": "gone"}
    if job.status not in FINISHED:
        return None
    result = (job.payload or {}).get("result") if job.status == "done" else None
    db.delete(job)
    return result if isinstance(result, dict) else {"ran": False, "why": "failed"}


def give_up(db: Session, job_id: int) -> None:
    """The request stops waiting. A job no worker took is deleted, its text with it; one that is
    running already holds no text and ends by itself (the daily cleanup removes it later)."""
    db.execute(delete(Job).where(Job.id == job_id, Job.status.in_(("queued", *FINISHED))))


# --- On the worker --------------------------------------------------------------------------


def run_job(db: Session, job: Job) -> None:
    """worker.main's handler. The text leaves the database before anything runs; whatever
    happens, the job ends with a result and never fails with a message (it could quote the
    file)."""
    payload = dict(job.payload or {})
    text = payload.pop("text", None)
    rel = str(payload.get("path") or "")
    until = float(payload.get("until") or 0)
    job.payload = {"path": rel, "until": until}
    db.commit()
    left = until - time.time()
    if not isinstance(text, str) or not rel:
        result: dict[str, Any] = {"ran": False, "why": "failed"}
    elif left < MIN_LEFT_S:
        result = {"ran": False, "why": "late"}
    else:
        try:
            result = check(rel, text, min(RUN_LIMIT_S, left))
        except Exception:  # noqa: BLE001 (nothing from inside the run may reach a message)
            result = {"ran": False, "why": "failed"}
    del text
    job.payload = {"path": rel, "until": until, "result": result}


def _place(root: Path, rel: str) -> Path:
    """Where the file goes in the temporary folder: its repo path, without any part that could
    step outside it, so the rules see its real name and ending."""
    parts = [p for p in rel.split("/") if p not in ("", ".", "..")] or ["file"]
    return root.joinpath(*parts)


def rule_files(rel: str) -> list[Path]:
    """Our rule files for this file's language (each starts with the language's rule prefix,
    prefilter.PREFIXES): a rule of another language can't fire in it, and loading only these
    keeps the run small. Empty means the whole folder."""
    prefix = prefilter.PREFIXES.get(prefilter.language_of(rel), "")
    if not prefix:
        return []
    return sorted(p for p in opengrep_run.OPENGREP_RULES.glob(f"{prefix}-*.yaml") if p.is_file())


def check(rel: str, text: str, limit: float = RUN_LIMIT_S) -> dict[str, Any]:
    """{"ran", "why" (when not), "findings"} for one file's text, from one Opengrep run."""
    exe = shutil.which("opengrep")
    if exe is None:
        return {"ran": False, "why": "not installed"}
    configs = rule_files(rel)
    with tempfile.TemporaryDirectory(prefix="secflash-file-") as tmp:
        root, work = Path(tmp) / "src", Path(tmp) / "work"
        target = _place(root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        work.mkdir()
        target.write_text(text, encoding="utf-8")
        name = target.relative_to(root).as_posix()
        try:
            part, _ = opengrep_run._one_run(  # noqa: SLF001 (the code scan's own run)
                exe, root, [name], work, "opengrep.json", limit, False, MEMORY_MB, configs
            )
        except opengrep_run._OverMemory:  # noqa: SLF001
            return {"ran": False, "why": "memory cap"}
        except subprocess.TimeoutExpired:
            return {"ran": False, "why": "time cap"}
        except (OSError, RuntimeError, ValueError, KeyError):
            return {"ran": False, "why": "failed"}
        hits = refine(root, [h for h in part.hits if h.file == name])
        rows = check_text.pattern_rows(rel, [(h.tool, h.rule, h.line, h.flow) for h in hits])
    out: dict[str, Any] = {"ran": name not in part.unread, "findings": rows}
    if name in part.unread:
        out["why"] = "unreadable"
    return out
