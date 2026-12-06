"""Measures the code pattern scan on deliberately vulnerable open-source apps: today's tools alone
against the same tools with Opengrep and our rules. For each repo in code_scan_repos.json it
downloads the pinned commit (never committed, never shipped), runs Bandit, ESLint (and gosec on Go
files) and then Opengrep under its real caps, and writes counts, run time and peak memory to
results.json and results.md. Expected-finding lists are small and hand-labelled; they are a smoke
check, not a score.

Run by .github/workflows/code-scan-benchmark.yml; not a test (pytest doesn't collect it).
Run: PYTHONPATH=.:api python tests/benchmark/code_scan.py --out results
Uses: worker.jobs.code_patterns, core.repo_scope, psutil. Used by: the workflow above.
"""

import argparse
import io
import json
import os
import shutil
import subprocess  # noqa: S404 (fixed binary and arguments, no shell)
import tarfile
import tempfile
import threading
import time
import urllib.request
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psutil

from core.repo_scope import DEFAULT_REPO_EXCLUDE, parse_repo_patterns
from worker.jobs.code_patterns import opengrep_run, to_findings, tools
from worker.jobs.code_patterns.rules import TOOLS, rule_of
from worker.jobs.code_patterns.tools import Hit, RunOut

REPOS = Path(__file__).parent / "code_scan_repos.json"
UNCAPPED_MB = 8000  # the second run when the cap stops the first, to learn what it would need


def fetch(repo: str, sha: str, dest: Path) -> None:
    """The commit's source archive, into dest. Extracted with the data filter: no links out."""
    url = f"https://codeload.github.com/{repo}/tar.gz/{sha}"
    with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310 (fixed https host)
        data = resp.read()
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(dest, filter="data")
    inner = next(dest.iterdir())  # the archive's one top folder
    for item in inner.iterdir():
        shutil.move(str(item), dest / item.name)
    inner.rmdir()


def measured[T](fn: Callable[[], T]) -> tuple[T, float, int]:
    """(result, seconds, peak MB of all child processes, sampled like the cap in
    opengrep_run.py)."""
    done = threading.Event()
    peak = [0]
    me = psutil.Process()

    def sample() -> None:
        while not done.wait(0.25):
            total = 0
            for child in me.children(recursive=True):
                try:
                    total += child.memory_info().rss
                except psutil.Error:
                    continue
            peak[0] = max(peak[0], total // (1024 * 1024))

    watcher = threading.Thread(target=sample, daemon=True)
    watcher.start()
    begin = time.monotonic()
    try:
        out = fn()
    finally:
        done.set()
        watcher.join()
    return out, round(time.monotonic() - begin, 1), peak[0]


def baseline(root: Path, files: dict[str, list[str]], work: Path) -> RunOut:
    """Today's tools, one at a time, as the scan runs them."""
    out = RunOut()
    runs: list[RunOut | None] = []
    if files["python"]:
        runs.append(tools.run_bandit(root, files["python"], sorted(TOOLS["bandit"])))
    if files["js"]:
        runs.append(tools.run_eslint(root, files["js"], work))
    if files["go"]:
        runs.append(tools.run_gosec(root, files["go"], sorted(TOOLS["gosec"]), work))
    for run in runs:
        if run is None:
            raise RuntimeError("a baseline tool is not installed")
        out.hits += run.hits
        out.unread |= run.unread
    return out


def category(hit: Hit) -> str | None:
    rule = rule_of(hit.tool, hit.rule)
    return rule.category if rule else None


def places(hits: list[Hit]) -> set[tuple[str, int, str]]:
    return {(h.file, h.line, c) for h in hits if (c := category(h))}


def file_categories(hits: list[Hit], repo: str, sha: str) -> set[tuple[str, str]]:
    findings = to_findings(hits, repo, sha)[0]
    return {(f.evidence["file"], f.evidence["category"]) for f in findings}


def run_opengrep(root: Path, files: list[str], work: Path) -> tuple[RunOut, float, int]:
    run = measured(lambda: opengrep_run.run_opengrep(root, files, work))
    if run[0] is None:
        raise RuntimeError("opengrep is not installed")
    return run[0], run[1], run[2]


def one_process_mb(root: Path, files: list[str], work: Path) -> int:
    """The kernel's own peak for Opengrep on every file in one process, without our chunks: a
    check on the sampled numbers, and what a bigger chunk would cost."""
    exe = shutil.which("opengrep")
    assert exe is not None
    proc = subprocess.Popen(  # noqa: S603
        [exe, *opengrep_run.opengrep_args(), *files],
        cwd=root,
        env=opengrep_run._opengrep_env(work),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _, _, usage = os.wait4(proc.pid, 0)
    proc.returncode = 0  # already reaped above
    return usage.ru_maxrss // 1024


def bench(entry: dict[str, Any], work: Path) -> dict[str, Any]:
    repo, sha = entry["repo"], entry["sha"]
    root = work / entry["name"]
    fetch(repo, sha, root)
    picked = tools.collect(root, [], parse_repo_patterns(DEFAULT_REPO_EXCLUDE))
    files = picked.files
    base, base_s, base_peak = measured(lambda: baseline(root, files, work))
    og, og_s, og_peak = run_opengrep(root, files["python"] + files["js"], work)
    result: dict[str, Any] = {
        "name": entry["name"],
        "repo": repo,
        "commit": sha,
        "files": {lang: len(found) for lang, found in files.items()},
        "skipped": len(picked.skipped),
        "baseline": {
            "seconds": base_s,
            "peak_mb": base_peak,
            "unread": len(base.unread),
            "findings": len(file_categories(base.hits, repo, sha)),
        },
        "opengrep": {
            "seconds": og_s,
            "peak_mb": og_peak,
            "peak_mb_in_one_run": og.peak_mb,
            "unread": len(og.unread),
            "stopped": og.stopped,
            "errors": og.errors,
            "not_read": sorted(og.unread),
            "hits": len(og.hits),
            "findings": len(file_categories(og.hits, repo, sha)),
            "by_rule": dict(Counter(h.rule for h in og.hits).most_common()),
            "one_process_peak_mb": one_process_mb(root, files["python"] + files["js"], work),
        },
    }
    if og.stopped:
        result["opengrep"]["uncapped"] = uncapped(root, files["python"] + files["js"], work)
    both = base.hits + og.hits
    before, after = file_categories(base.hits, repo, sha), file_categories(both, repo, sha)
    result["combined"] = {
        "findings": len(after),
        "new_findings": len(after - before),
        "lines_both_tools_flag": len(places(base.hits) & places(og.hits)),
        # File, line and rule only: enough to label by hand, nothing quoted from the repo.
        "opengrep_hits": sorted(f"{h.file}:{h.line} {h.rule}" for h in og.hits),
    }
    result["expected"] = [
        {**want, "before": (want["file"], want["category"]) in before}
        | {"after": (want["file"], want["category"]) in after}
        for want in entry["expected"]
    ]
    shutil.rmtree(root, ignore_errors=True)
    return result


def uncapped(root: Path, files: list[str], work: Path) -> dict[str, Any]:
    """What a run would have needed: the caps lifted, every file in one process."""
    memory, budget, chunk = (
        opengrep_run.OPENGREP_MEMORY_MB,
        opengrep_run.OPENGREP_BUDGET,
        opengrep_run.OPENGREP_CHUNK,
    )
    opengrep_run.OPENGREP_MEMORY_MB, opengrep_run.OPENGREP_BUDGET = UNCAPPED_MB, 1800
    opengrep_run.OPENGREP_CHUNK = len(files)
    try:
        og, seconds, peak = run_opengrep(root, files, work)
    finally:
        opengrep_run.OPENGREP_MEMORY_MB, opengrep_run.OPENGREP_BUDGET = memory, budget
        opengrep_run.OPENGREP_CHUNK = chunk
    return {"seconds": seconds, "peak_mb": peak, "hits": len(og.hits), "stopped": og.stopped}


def markdown(results: list[dict[str, Any]]) -> str:
    cap = opengrep_run.OPENGREP_MEMORY_MB
    head = (
        f"Opengrep cap: {cap} MB per run, {opengrep_run.OPENGREP_BUDGET} s in all, "
        f"{opengrep_run.OPENGREP_CHUNK} files per run. Findings are one per file and category.\n\n"
        "| Repo | Py/JS files | Today: findings, s, MB | Opengrep: hits, findings, s, MB, "
        "one process MB, not read, stopped | Together: findings, new, lines both flag | "
        "Expected: before, after |\n|---|---|---|---|---|---|\n"
    )
    rows = []
    for r in results:
        b, o, c = r["baseline"], r["opengrep"], r["combined"]
        hit_before = sum(e["before"] for e in r["expected"])
        hit_after = sum(e["after"] for e in r["expected"])
        rows.append(
            f"| {r['name']} | {r['files']['python']}/{r['files']['js']} "
            f"| {b['findings']}, {b['seconds']}, {b['peak_mb']} "
            f"| {o['hits']}, {o['findings']}, {o['seconds']}, {o['peak_mb']}, "
            f"{o['one_process_peak_mb']}, {o['unread']}, {o['stopped'] or 'no'} "
            f"| {c['findings']}, {c['new_findings']}, {c['lines_both_tools_flag']} "
            f"| {hit_before}, {hit_after} of {len(r['expected'])} |"
        )
    missed = [
        f"- {r['name']}: {e['file']} ({e['category']}): {e['note']}"
        for r in results
        for e in r["expected"]
        if not e["after"]
    ]
    uncapped_notes = [
        f"- {r['name']} without caps: {r['opengrep']['uncapped']}"
        for r in results
        if r["opengrep"].get("uncapped")
    ]
    tail = ""
    if uncapped_notes:
        tail += "\n\nStopped by a cap, then run again with the caps lifted:\n"
        tail += "\n".join(uncapped_notes)
    if missed:
        tail += "\n\nExpected but not found:\n" + "\n".join(missed)
    return head + "\n".join(rows) + tail + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("results"))
    parser.add_argument("--only", help="run one repo by name")
    args = parser.parse_args()
    entries = json.loads(REPOS.read_text(encoding="utf-8"))["repos"]
    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    for entry in entries:
        if args.only and entry["name"] != args.only:
            continue
        with tempfile.TemporaryDirectory(prefix="secflash-bench-") as tmp:
            print(f"== {entry['name']}", flush=True)
            results.append(bench(entry, Path(tmp)))
            print(json.dumps(results[-1], indent=1), flush=True)
    (args.out / "results.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    (args.out / "results.md").write_text(markdown(results), encoding="utf-8")


if __name__ == "__main__":
    main()
