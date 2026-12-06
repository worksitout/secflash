"""Running Opengrep with our own rules on a cloned repo: the fixed arguments, a short environment,
a memory and time cap per run, the reader of its JSON output, and run_opengrep over the files
prefilter.py picks, in chunks under a time budget.
Uses: subprocess, psutil, .tools (Hit, RunOut, the caps), .flow, .prefilter.
Used by: worker.jobs.code_patterns, worker.jobs.file_opengrep, worker.jobs.build.decompile.
"""

import json
import os
import re
import secrets
import shutil
import subprocess  # noqa: S404 (fixed binaries and arguments, no shell)
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from worker.jobs.code_patterns.flow import read_flow
from worker.jobs.code_patterns.prefilter import cross_runs, pick
from worker.jobs.code_patterns.tools import (
    INFRA,
    MAX_FILE_BYTES,
    TIMEOUT,
    Hit,
    RunOut,
    _chunks,
    _rel,
)

if TYPE_CHECKING:
    import psutil

OPENGREP_RULES = INFRA / "opengrep"
OPENGREP_CHUNK = 100  # files per run: small enough that one huge run can't take the whole cap
OPENGREP_MEMORY_MB = 1024  # like the other tools: the worker's limit is 1536 MB
OPENGREP_BUDGET = TIMEOUT  # seconds for all of its runs together: a job is reaped after 30 min
OPENGREP_POLL = 0.25
# Following data across files (Opengrep 2, --enable-interfile) costs more memory and time, and a
# language's request files are handed over in every run with its dangerous calls (see
# prefilter.cross_runs): at most twice the parsing for that language. Its own limits are
# --max-memory (the same cap) and --interfile-timeout per rule; ours on top: a run that goes over
# the memory cap, takes longer than OPENGREP_CROSS_RUN, or says it left rules out is done again
# one file at a time, and so is the rest of the scan.
OPENGREP_CROSS_FILE = True
OPENGREP_CROSS_RULE = 60  # seconds one rule may spend following data across files
OPENGREP_CROSS_RUN = 180  # seconds one run may take with it on


class _OverMemory(Exception):
    """A capped run went over its memory cap (OPENGREP_MEMORY_MB for Opengrep) and was stopped."""


class _Stopped(Exception):
    """A capped run was stopped because its caller's own check said so (too much output)."""


def opengrep_args(
    cross_file: bool = OPENGREP_CROSS_FILE,
    memory_mb: int = OPENGREP_MEMORY_MB,
    configs: Iterable[Path] = (),
) -> list[str]:
    """Our rule folder only, never config from the repo or the Semgrep registry.

    The file list is on the command line, which alone skips .gitignore and .semgrepignore; the
    ignore file name is random as well, so no file in a repo can have it. --disable-nosem keeps
    every hit a `# nosem`, `# nosemgrep` or `# noopengrep` comment would hide (they come back
    marked is_ignored, and we don't read that mark). --opengrep-ignore-pattern can't do this: it
    adds a prefix next to those three instead of replacing them.

    --taint-intrafile follows values across functions inside one file. --enable-interfile
    (Opengrep 2) follows them into other files as well, for the rules that carry
    `options.taint_interfile: true`: all of ours do. --max-memory also bounds that search, and
    --interfile-timeout the seconds one rule may spend on it. With a file list on the command
    line Opengrep 2.0.0 builds its index of the repo only when --project-root names it (measured
    on the server, 2026-11-19): "." is the clone, which every run has as its working folder.
    That option also makes Opengrep treat the folder as one without git and look for ignore
    files at its top: --no-git-ignore and the random ignore file name already rule both out,
    and result paths stay relative to the clone. -j 1 keeps one parse tree in memory at a time.
    The last two arguments keep source text out of the JSON output as far as Opengrep allows.
    Not passed since Opengrep 2: --experimental (it selects nothing) and
    --disable-version-check (no longer a flag: Opengrep never asks a server for its version).
    memory_mb and configs: a smaller cap, and only the rule files of the file's language (files
    of our rule folder), for the one-file check (worker.jobs.file_opengrep).
    """
    config = [a for path in configs for a in ("--config", str(path))]
    args = [
        "scan", "--json", "--quiet", *(config or ["--config", str(OPENGREP_RULES)]),
        "--no-rewrite-rule-ids", "--taint-intrafile", "--disable-nosem", "--no-git-ignore",
        f"--semgrepignore-filename=.secflash-none-{secrets.token_hex(8)}",
        "--jobs", "1", "--max-memory", str(memory_mb),
        "--timeout", "5", "--timeout-threshold", "3", "--max-target-bytes", str(MAX_FILE_BYTES),
        "--max-lines-per-finding", "1", "--max-chars-per-line", "1",
    ]  # fmt: skip
    if cross_file:
        args += [
            "--enable-interfile", "--project-root", ".",
            "--interfile-timeout", str(OPENGREP_CROSS_RULE),
        ]  # fmt: skip
    return args


def _opengrep_env(work: Path) -> dict[str, str]:
    """A short list, not the worker's environment: no SEMGREP_* or OPENGREP_* setting can reach
    it, and neither can the worker's own keys. Its home is in the scan's folder, so what it
    writes there goes with the clone. SYSTEMROOT and TEMP only matter on Windows (dev)."""
    home = work / "opengrep-home"
    home.mkdir(exist_ok=True)
    kept = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
    return {**kept, "HOME": str(home), "LC_ALL": "C.UTF-8"}


def _tree_mb(proc: "psutil.Process") -> int:
    """Memory in use by a process and everything it started."""
    import psutil

    total = 0
    try:
        for p in [proc, *proc.children(recursive=True)]:
            try:
                total += p.memory_info().rss
            except psutil.Error:
                continue
    except psutil.Error:
        return 0
    return total // (1024 * 1024)


def _run_capped(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    output: Path,
    limit: float,
    memory_mb: int | None = None,
    stop: Callable[[], bool] | None = None,
) -> tuple[int, int]:
    """(exit code, peak MB) of one run, stopped at the memory cap (memory_mb, or Opengrep's when
    none is given) or after `limit` seconds. The output goes to a file and stderr nowhere:
    neither ever reaches a message or a log. `stop` is asked at every look (four times a
    second) and ends the run with _Stopped when it says yes: the jadx runner
    (worker.jobs.build.decompile) uses it to cap what a run writes to disk."""
    # Imported here: psutil is a worker-only package (see worker.cancel).
    import psutil

    memory_mb = OPENGREP_MEMORY_MB if memory_mb is None else memory_mb

    with output.open("wb") as fh:
        proc = subprocess.Popen(  # noqa: S603
            cmd, cwd=cwd, env=env, stdout=fh, stderr=subprocess.DEVNULL
        )
    peak = 0
    deadline = time.monotonic() + limit
    try:
        watched = psutil.Process(proc.pid)
    except psutil.Error:
        return proc.wait(), 0
    try:
        while True:
            try:
                return proc.wait(timeout=OPENGREP_POLL), peak
            except subprocess.TimeoutExpired:
                peak = max(peak, _tree_mb(watched))
            if peak > memory_mb:
                raise _OverMemory()
            if stop is not None and stop():
                raise _Stopped()
            if time.monotonic() > deadline:
                raise subprocess.TimeoutExpired(cmd[0], limit)
    finally:
        if proc.poll() is None:
            try:
                tree = [*watched.children(recursive=True), watched]
            except psutil.Error:  # it ended just now
                tree = [watched]
            for p in tree:
                try:
                    p.kill()
                except psutil.Error:
                    continue
            proc.wait()


# Error kinds that mean a cross-file run left rules out. A rule that follows data across files
# runs only in that search: when Opengrep can't build its index of the repo, or the search runs
# out of memory or time, the rule did not run on the files at all.
_CROSS_GAVE_UP = {"OOM during interfile analysis", "Timeout during interfile analysis"}
_LEFT_OUT = "did not run"  # in the warning for files the index leaves out; matched, never kept


def _read_opengrep(raw: str, root: Path, out: RunOut) -> bool:
    """Keep the rule id, the file, the line and the locations on the data's path (flow.py).
    Nothing else is read: the output also carries the matched code (extra.lines), its variables
    (extra.metavars), the code at each step of the path (inside extra.dataflow_trace) and tool
    messages, any of which can quote a secret. Returns whether the run says it left rules out
    of its cross-file search (which only a run with that search on can say)."""
    report = json.loads(raw or "{}")
    for r in report.get("results") or []:
        trace = (r.get("extra") or {}).get("dataflow_trace")
        out.hits.append(
            Hit(
                "opengrep",
                r["check_id"],
                _rel(r["path"], root),
                int(r["start"]["line"]),
                flow=read_flow(trace, lambda path: _rel(path, root)),
            )
        )
    # Timeouts, memory stops and syntax errors: only which file and what kind, never the message.
    gave_up = False
    for e in report.get("errors") or []:
        if e.get("path"):
            out.unread.add(_rel(e["path"], root))
        kind = e.get("type")
        kind = str(kind[0] if isinstance(kind, list) else kind)
        out.errors[kind] = out.errors.get(kind, 0) + 1
        gave_up = (
            gave_up
            or kind in _CROSS_GAVE_UP
            or (kind in ("Out of memory", "Timeout") and not e.get("path"))
            or (kind == "SemgrepWarning" and _LEFT_OUT in str(e.get("message") or ""))
        )
    return gave_up


def _one_run(
    exe: str,
    root: Path,
    chunk: list[str],
    work: Path,
    name: str,
    limit: float,
    cross: bool,
    memory_mb: int = OPENGREP_MEMORY_MB,
    configs: Iterable[Path] = (),
) -> tuple[RunOut, bool]:
    """One run over one chunk: what it found, and whether its cross-file search left rules out.
    Raises what _run_capped raises, and RuntimeError on any other non-zero exit."""
    output = work / name
    part = RunOut()
    try:
        code, part.peak_mb = _run_capped(
            [exe, *opengrep_args(cross, memory_mb, configs), *chunk],
            root,
            _opengrep_env(work),
            output,
            limit,
            memory_mb,
        )
        if code != 0:
            raise RuntimeError(f"opengrep exited {code}")
        gave_up = _read_opengrep(output.read_text(encoding="utf-8"), root, part)
    finally:
        output.unlink(missing_ok=True)  # it holds a few characters of source
    return part, gave_up and cross


def run_opengrep(root: Path, files: list[str], work: Path) -> RunOut | None:
    """Our taint rules on the files one of them could report in, one run per OPENGREP_CHUNK
    files or so, one after the other, under a memory cap and a time budget. Following data
    across files, each run with a language's dangerous calls also gets that language's request
    files (prefilter.cross_runs), so those are read in more than one run and a hit in one of
    them is kept once. Data is followed across files until a run can't afford it (see
    OPENGREP_CROSS_FILE): from that run on, the files a rule could report in read alone, which
    no finished run had, are read one file at a time, so the dearer search never costs what the
    plain one finds. A plain run that hits a cap leaves its files unread and the next run goes
    on, so one huge file costs a chunk and not the scan. Any other non-zero exit (a bad rule, a
    crash, a cancelled scan) fails the tool: a partial run must not look like a clean one.
    Scala files with Akka or Pekko HTTP routes get one more plain run (_scala_routes)."""
    exe = shutil.which("opengrep")
    if exe is None:
        return None
    cross = OPENGREP_CROSS_FILE
    picked = pick(root, files)
    plain = _chunks(picked.alone, OPENGREP_CHUNK)
    runs = cross_runs(picked, OPENGREP_CHUNK) if cross else plain
    out = RunOut(parsed=len(picked.cross if cross else picked.alone))
    done: set[str] = set()  # files a finished cross-file run had as targets
    seen: set[tuple[str, str, int]] = set()  # a request file is in several runs: one hit each
    begin = time.monotonic()
    n = 0
    while runs:
        chunk = runs.pop(0)
        name = f"opengrep-{n}.json"
        n += 1
        part: RunOut | None = None
        if cross:
            why = ""
            if (left := OPENGREP_BUDGET - (time.monotonic() - begin)) > 0:
                try:
                    limit = min(left, OPENGREP_CROSS_RUN)
                    part, gave_up = _one_run(exe, root, chunk, work, name, limit, True)
                    why = "left out" if gave_up else ""
                except _OverMemory:
                    out.peak_mb = max(out.peak_mb, OPENGREP_MEMORY_MB)
                    why = "memory cap"
                except subprocess.TimeoutExpired:
                    why = "time cap"
            else:  # out of time: what no finished run had is not read
                out.unread.update(rel for rel in picked.cross if rel not in done)
                out.stopped = "time cap"
                break
            if why:
                # One file at a time from here: the files a rule could report in read alone,
                # this run's included, that no finished cross-file run had.
                cross, out.narrowed = False, why
                runs = _chunks([rel for rel in picked.alone if rel not in done], OPENGREP_CHUNK)
                continue
            done.update(chunk)
        else:
            left = OPENGREP_BUDGET - (time.monotonic() - begin)
            if left <= 0:
                out.unread.update(chunk)
                out.stopped = "time cap"
                continue
            try:
                part, _ = _one_run(exe, root, chunk, work, name, left, False)
            except _OverMemory:
                out.peak_mb = max(out.peak_mb, OPENGREP_MEMORY_MB)
                out.unread.update(chunk)
                out.stopped = "memory cap"
                continue
            except subprocess.TimeoutExpired:
                out.unread.update(chunk)
                out.stopped = "time cap"
                continue
        if part is None:  # never: a cross-file run without a result gave a reason above
            continue
        _merge(out, part, seen)
    if OPENGREP_CROSS_FILE and not out.narrowed and not out.stopped:
        _scala_routes(exe, root, picked.alone, work, begin, out, seen)
    out.seconds = round(time.monotonic() - begin, 1)
    return out


def _merge(out: RunOut, part: RunOut, seen: set[tuple[str, str, int]]) -> None:
    for hit in part.hits:
        if (key := (hit.rule, hit.file, hit.line)) not in seen:
            seen.add(key)
            out.hits.append(hit)
    out.unread |= part.unread
    out.peak_mb = max(out.peak_mb, part.peak_mb)
    for kind, count in part.errors.items():
        out.errors[kind] = out.errors.get(kind, 0) + count


# Opengrep 2.0.0 following data across files misses most Akka and Pekko HTTP routes (measured
# 2026-12-01: `object Routes { val r = parameter("f") { f => getFromFile(f) } }` and routes joined
# with ~ in a class give nothing with --enable-interfile and a hit without it). Files that use
# their route directives are read once more without it (data still followed between the
# functions of each file); a hit both runs give is kept once.
_ROUTES = re.compile(rb"\b(?:akka|pekko)\.http\b")


def _scala_routes(
    exe: str,
    root: Path,
    alone: list[str],
    work: Path,
    begin: float,
    out: RunOut,
    seen: set[tuple[str, str, int]],
) -> None:
    files = []
    for rel in alone:
        if not rel.endswith((".scala", ".sc")):
            continue
        try:
            head = (root / rel).read_bytes()[:200_000]
        except OSError:
            continue
        if _ROUTES.search(head):
            files.append(rel)
    for i, chunk in enumerate(_chunks(files, OPENGREP_CHUNK)):
        left = OPENGREP_BUDGET - (time.monotonic() - begin)
        if left <= 0:
            return
        try:
            part, _ = _one_run(exe, root, chunk, work, f"opengrep-scala-{i}.json", left, False)
        except (_OverMemory, subprocess.TimeoutExpired):
            return
        if part is not None:
            _merge(out, part, seen)
