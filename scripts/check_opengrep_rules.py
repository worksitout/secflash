"""Runs every Opengrep rule of ours against its samples with the real binary, as
tests/test_opengrep_rules.py does, and prints PASS or FAIL per rule with the lines expected and
the lines that came out (the worker container has no pytest). The samples go through the
worker's own run_opengrep, so the same pick of files and the same runs (prefilter.py) as a scan.
When the run fails or reports
errors it runs each rule file alone and prints what Opengrep says about the ones it refuses.
Uses: opengrep on PATH, and the
worker, infra/code-patterns and tests/fixtures/code_patterns of the tree in SECFLASH_APP_DIR.
Used by: the owner: SECFLASH_APP_DIR=<tree> python <tree>/scripts/check_opengrep_rules.py
"""

import json
import os
import re
import shutil
import subprocess  # noqa: S404 (opengrep --version, and one rule file at a time after a failure)
import sys
import tempfile
from pathlib import Path

APP = Path(os.environ.get("SECFLASH_APP_DIR") or Path(__file__).resolve().parents[1]).resolve()
sys.path.insert(0, str(APP))  # this tree's worker and core, not an installed copy

from worker.jobs.code_patterns import opengrep_run, prefilter  # noqa: E402

SAMPLES = APP / "tests" / "fixtures" / "code_patterns" / "opengrep"
EXPECT = re.compile(r"expect: ([\w-]+)")
Place = tuple[str, int]  # (sample file, line)


def _places(found: set[Place]) -> str:
    return ", ".join(f"{file}:{line}" for file, line in sorted(found)) or "nothing"


def _name_the_rule(exe: str) -> None:
    """After a run that failed or reported errors: each rule file alone over the samples, so a
    file Opengrep cannot load is named with what Opengrep says about it. The runner itself
    never keeps that text (it can quote a scanned repo); here the only source is our samples."""
    print("each rule file alone, to name the one Opengrep refuses:")
    for path in sorted(opengrep_run.OPENGREP_RULES.glob("*.yaml")):
        cmd = [exe, "scan", "--json", "--quiet", "--no-git-ignore", "--config", str(path), "."]
        try:
            run = subprocess.run(  # noqa: S603
                cmd,
                cwd=SAMPLES,
                capture_output=True,
                text=True,
                check=False,
                stdin=subprocess.DEVNULL,
                timeout=300,
            )
        except subprocess.TimeoutExpired:
            print(f"  {path.name}: no answer in 300 s")
            continue
        try:
            errors = json.loads(run.stdout or "{}").get("errors") or []
        except ValueError:
            errors = []
        said = [e for e in errors if not e.get("path")]  # about the rule, not about a sample
        if run.returncode == 0 and not said:
            continue
        print(f"  {path.name}: exit {run.returncode}")
        for e in said[:5]:
            message = " ".join(str(e.get("message") or "").split())[:400]
            print(f"    {e.get('type')}: {message}")
        for line in (run.stderr or "").strip().splitlines()[-8:]:
            print(f"    | {line[:300]}")


def main() -> int:
    exe = shutil.which("opengrep")
    if exe is None:
        print("FAIL: opengrep is not on PATH")
        return 1
    version = subprocess.run(  # noqa: S603
        [exe, "--version"], capture_output=True, text=True, check=False, stdin=subprocess.DEVNULL
    )
    said = (version.stdout or version.stderr).strip().splitlines()
    print(f"opengrep: {exe} ({said[0] if said else 'no version printed'})")
    print(f"code tree: {APP}")
    if Path(opengrep_run.__file__).resolve().parents[3] != APP:
        where = opengrep_run.__file__
        print(f"FAIL: worker.jobs.code_patterns was loaded from {where}, not this tree")
        return 1
    rules = sorted(f"sf-{p.stem}" for p in opengrep_run.OPENGREP_RULES.glob("*.yaml"))
    files = sorted(p.relative_to(SAMPLES).as_posix() for p in SAMPLES.rglob("*") if p.is_file())
    if not rules or not files:
        print(f"FAIL: no rule files in {opengrep_run.OPENGREP_RULES} or no samples in {SAMPLES}")
        return 1
    want: dict[str, set[Place]] = {}
    for rel in files:
        lines = (SAMPLES / rel).read_text(encoding="utf-8").splitlines()
        for n, line in enumerate(lines, 1):
            for rule in EXPECT.findall(line):
                want.setdefault(rule, set()).add((rel, n))
    print(f"arguments: {' '.join(opengrep_run.opengrep_args())}")
    # The same pick and runs the worker makes: run_opengrep below cuts the files this way.
    runs = prefilter.cross_runs(prefilter.pick(SAMPLES, files), opengrep_run.OPENGREP_CHUNK)
    print(f"runs across files: {len(runs)}, of {', '.join(str(len(r)) for r in runs)} files")
    with tempfile.TemporaryDirectory() as work:
        try:
            res = opengrep_run.run_opengrep(SAMPLES, files, Path(work))
        except RuntimeError as exc:  # a rule that doesn't load, a crash
            print(f"FAIL: {exc}")
            _name_the_rule(exe)
            return 1
    if res is None:
        print("FAIL: opengrep was not found by the runner")
        return 1
    got: dict[str, set[Place]] = {}
    for hit in res.hits:
        got.setdefault(hit.rule, set()).add((hit.file, hit.line))
    print(
        f"{len(rules)} rules, {len(files)} sample files, {res.parsed} handed to Opengrep, "
        f"{len(res.hits)} hits, {res.seconds} s, peak {res.peak_mb} MB"
    )
    failed = 0
    for rule in sorted({*rules, *want, *got}):
        expected, came = want.get(rule, set()), got.get(rule, set())
        note = "" if rule in rules else " (no rule file with this id)"
        if expected == came and expected and not note:
            print(f"PASS {rule}: {len(came)} lines")
            continue
        failed += 1
        print(f"FAIL {rule}{note}")
        print(f"     expected: {_places(expected)}")
        print(f"     came out: {_places(came)}")
        print(f"     missing:  {_places(expected - came)}")
        print(f"     extra:    {_places(came - expected)}")
    # What the pytest version also asserts: nothing stopped, nothing unread.
    run_ok = not res.stopped and not res.unread
    print(
        f"across files: {'given up (' + res.narrowed + ')' if res.narrowed else 'on in every run'}"
    )
    print(f"stopped: {res.stopped or 'no'}; unread: {sorted(res.unread) or 'none'}")
    print(f"error kinds: {res.errors or 'none'}")
    if res.errors:
        _name_the_rule(exe)
    with_flow = sum(1 for h in res.hits if h.flow)
    other_file = sum(1 for h in res.hits if h.flow and {f for _, f, _ in h.flow.steps} != {h.file})
    print(
        f"hits with a path: {with_flow} of {len(res.hits)}; path through another file: {other_file}"
    )
    if failed or not run_ok:
        print(f"RESULT: FAIL ({failed} of {len({*rules, *want, *got})} rules)")
        return 1
    print(f"RESULT: PASS ({len(rules)} rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
