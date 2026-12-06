"""Tests for Vue and Svelte files in the code pattern scan: they are picked up as their own
language, only ESLint gets them, and a real ESLint run (where node and the runner are installed)
catches exactly the lines marked `expect: <rule>` in tests/fixtures/code_patterns/sfc, at the line
numbers of the original file, in the script blocks and for v-html / {@html} with a value. Also the
changed-lines filter a pull request review uses.

Uses: worker.jobs.code_patterns, tests/fixtures/code_patterns/sfc. Used by: pytest.
"""

import re
import shutil
from pathlib import Path

import pytest

from core.codes import resolve
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import tools

FIX = Path(__file__).parent / "fixtures" / "code_patterns" / "sfc"
REPO, SHA = "me/shop", "abc123def4567890"
EXPECT = re.compile(r"expect: ([\w/-]+)")
FILES = [
    "src/Broken.vue",
    "src/Feed.svelte",
    "src/Profile.vue",
    "src/Safe.svelte",
    "src/Safe.vue",
]

needs_eslint = pytest.mark.skipif(
    shutil.which("node") is None or tools.eslint_runner() is None,
    reason="node or the ESLint runner (npm ci in infra/code-patterns/eslint) not installed",
)


def _expected() -> set[tuple[str, str, int]]:
    want: set[tuple[str, str, int]] = set()
    for rel in FILES:
        for n, line in enumerate((FIX / rel).read_text(encoding="utf-8").splitlines(), 1):
            want |= {(rule, rel, n) for rule in EXPECT.findall(line)}
    return want


def test_components_are_their_own_language_and_only_eslint_reads_them(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = tmp_path / "repo"
    shutil.copytree(FIX, root)
    (root / "src" / "api.ts").write_text("export const a = 1\n", encoding="utf-8")
    got = tools.collect(root, [], [])
    assert got.files["sfc"] == FILES and got.files["js"] == ["src/api.ts"]
    seen: dict[str, list[str]] = {}

    def fake(name: str):  # type: ignore[no-untyped-def]
        def run(root: Path, files: list[str], *rest: object) -> tools.RunOut:
            seen[name] = files
            return tools.RunOut()

        return run

    monkeypatch.setattr(cp, "run_eslint", fake("eslint"))
    monkeypatch.setattr(cp, "run_opengrep", fake("opengrep"))
    res = cp.scan(root, REPO, SHA, [], [], tmp_path)
    assert seen == {"eslint": ["src/api.ts", *FILES], "opengrep": ["src/api.ts"]}
    assert res.stats["files"]["sfc"] == 5
    assert res.scanners["eslint"] == "ran on 6 files: 0 found"


def test_a_repo_with_only_components_still_gets_eslint(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    res = cp.scan(FIX, REPO, SHA, [], [], tmp_path)
    assert res.scanners["eslint"] == "not installed"
    assert res.scanners["opengrep"] == (
        "no Python, JavaScript/TypeScript, Ruby, PHP, Elixir, C#, Rust, C/C++, Dart, Scala, Lua, "
        "VB.NET, Clojure, Apex, Swift, Crystal, R, Go or Java/Kotlin files"
    )


def test_every_marked_rule_is_one_we_keep() -> None:
    expected = _expected()
    assert {rel for _, rel, _ in expected} == {"src/Feed.svelte", "src/Profile.vue"}
    assert {rule for rule, _, _ in expected} <= set(cp.TOOLS["eslint"])


@needs_eslint
def test_real_eslint_catches_the_marked_lines_and_nothing_else(tmp_path: Path) -> None:
    res = tools.run_eslint(FIX, FILES, tmp_path)
    assert res is not None
    assert res.unread == {"src/Broken.vue"}  # its script doesn't parse: kept open, no finding
    assert {(h.rule, h.file, h.line) for h in res.hits} == _expected()


@needs_eslint
def test_findings_point_at_the_original_file_and_line(tmp_path: Path) -> None:
    res = cp.scan(FIX, REPO, SHA, [], [], tmp_path)
    assert res.scanners["eslint"] == "ran on 5 files, 1 not readable: 5 found"
    xss = {f.evidence["file"]: f for f in res.findings if f.check_id == "code.pattern.xss"}
    assert set(xss) == {"src/Feed.svelte", "src/Profile.vue"}
    vue = xss["src/Profile.vue"]
    assert resolve(vue.check_id).code == "SF-SEC-710" and vue.severity == "info"
    assert vue.location == "me/shop/src/Profile.vue"
    assert vue.evidence["lines"] == [6, 8, 34]  # v-html, :innerHTML, innerHTML in <script setup>
    assert vue.evidence["link"].endswith("/src/Profile.vue#L6")
    assert xss["src/Feed.svelte"].evidence["lines"] == [16, 27, 28]


@needs_eslint
def test_a_review_reports_only_the_changed_lines(tmp_path: Path) -> None:
    only = {"src/Profile.vue": {6}, "src/Feed.svelte": {1, 2}}
    res = cp.scan(FIX, REPO, SHA, [], [], tmp_path, only=only)
    assert res.scanners["eslint"].startswith("ran on 2 files")
    (found,) = res.findings
    assert found.evidence["file"] == "src/Profile.vue" and found.evidence["lines"] == [6]
