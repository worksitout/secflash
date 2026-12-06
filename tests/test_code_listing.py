"""Tests for how many files of one kind of risky pattern the code scan lists, and which first: a
traced path, then the worse rating, then the app's own shipped code before test, example, seed
and helper files; a ceiling per kind far above any normal repo; every file left off counted in
the scanners notes and in the scan's notes, never dropped silently; a small repo unchanged.

Uses: worker.jobs.code_patterns (to_findings, listing_order, not_listed, scan),
core.scan_notes. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.scan_notes import code_scan_notes
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import tools
from worker.jobs.code_patterns.flow import SINK, SOURCE, Flow
from worker.jobs.code_patterns.tools import Hit

REPO, SHA = "me/shop", "abc123def4567890"


def _traced(rule: str, file: str, line: int = 9) -> Hit:
    flow = Flow(((SOURCE, file, line - 2), (SINK, file, line)))
    return Hit("opengrep", rule, file, line, flow=flow)


def _files(findings: list) -> list[str]:
    return [f.evidence["file"] for f in findings]


def test_the_ceiling_is_far_above_a_normal_repo() -> None:
    # As many as the API routes a scan lists; the old 20 cut real findings off DVWA's list.
    assert cp.CATEGORY_CAP == 500


def test_a_small_repo_lists_every_file_and_says_nothing() -> None:
    hits = [
        Hit("opengrep", "sf-php-xss", f"vulnerabilities/m{i}/source/low.php", 8) for i in range(32)
    ]
    findings, counts, capped = cp.to_findings(hits, REPO, SHA)
    assert len(findings) == 32 and not capped
    assert counts["xss"] == {"found": 32, "shown": 32, "title": "HTML output not escaped"}
    assert all("category_total" not in f.evidence for f in findings)
    assert cp.not_listed(counts) == ""
    assert code_scan_notes({"patterns": {"categories": counts}}) == []


def test_order_traced_then_rating_then_shipped_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cp, "CATEGORY_CAP", 4)
    hits = [
        Hit("eslint", "sf/html-from-values", "a_info.js", 3),  # info, shipped
        Hit("opengrep", "sf-js-xss", "examples/b_demo.js", 3),  # medium, an example file
        Hit("opengrep", "sf-js-xss", "src/z_page.js", 3),  # medium, shipped
        Hit("opengrep", "sf-js-xss", "db/seeds/c_seed.js", 3),  # medium, a seed file
        _traced("sf-js-xss", "src/zz_traced.js"),  # medium with a traced path
        Hit("opengrep", "sf-js-xss", "src/a_page.js", 3),  # medium, shipped
    ]
    findings, counts, capped = cp.to_findings(hits, REPO, SHA)
    assert _files(findings) == [
        "src/zz_traced.js",
        "src/a_page.js",
        "src/z_page.js",
        "db/seeds/c_seed.js",
    ]
    # The info finding goes last whatever its name; the example and the seed tie, by name.
    assert capped == {("xss", "examples/b_demo.js"), ("xss", "a_info.js")}
    assert counts["xss"]["found"] == 6 and counts["xss"]["shown"] == 4
    assert all(f.evidence["category_total"] == 6 for f in findings)


def test_a_traced_critical_comes_before_an_untraced_one() -> None:
    hits = [
        Hit("bandit", "B608", "app/a.py", 3, "MEDIUM", "HIGH"),
        _traced("sf-py-sql", "app/z.py"),
    ]
    findings, _, _ = cp.to_findings(hits, REPO, SHA)
    assert _files(findings) == ["app/z.py", "app/a.py"]
    assert [f.severity for f in findings] == ["critical", "medium"]


def test_helper_code_marked_before_the_cap_is_listed_after_app_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cp, "CATEGORY_CAP", 1)
    (tmp_path / "apps/web/scripts").mkdir(parents=True)
    (tmp_path / "apps/web/package.json").write_text(json.dumps({"name": "web"}))
    hits = [
        Hit("opengrep", "sf-js-xss", "apps/web/scripts/a_build.js", 3),
        Hit("opengrep", "sf-js-xss", "apps/web/src/z_page.js", 3),
    ]
    findings, _, capped = cp.to_findings(hits, REPO, SHA, tmp_path)
    assert _files(findings) == ["apps/web/src/z_page.js"]
    assert capped == {("xss", "apps/web/scripts/a_build.js")}
    # Without the repo at hand only the path speaks: the names decide.
    findings, _, _ = cp.to_findings(hits, REPO, SHA)
    assert _files(findings) == ["apps/web/scripts/a_build.js"]


def test_what_is_left_off_is_counted_and_said(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cp, "CATEGORY_CAP", 2)
    hits = [Hit("opengrep", "sf-js-xss", f"src/p{i}.js", 3) for i in range(5)]
    hits += [Hit("opengrep", "sf-js-sql", f"src/q{i}.js", 3) for i in range(3)]
    hits.append(Hit("eslint", "sf/tls-off", "src/net.js", 1))
    findings, counts, capped = cp.to_findings(hits, REPO, SHA)
    assert len(findings) == 5 and len(capped) == 4
    assert cp.not_listed(counts) == (
        "4 more files found but not listed (1 SQL built from strings, 3 HTML output not "
        "escaped): each kind lists at most 2 files, the worst first"
    )
    assert code_scan_notes({"patterns": {"categories": counts}}) == [
        "1 file with SQL built from strings was found but not listed: only the worst 2 of 3 are "
        "shown as issues.",
        "3 files with HTML output not escaped were found but not listed: only the worst 2 of 5 "
        "are shown as issues.",
    ]


def test_a_title_reads_inside_a_sentence() -> None:
    from core.scan_notes import in_sentence

    assert in_sentence("Weak hashing or encryption") == "weak hashing or encryption"
    assert in_sentence("SQL built from strings") == "SQL built from strings"
    assert in_sentence("") == ""


def test_the_scan_names_the_files_left_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cp, "CATEGORY_CAP", 1)
    for i in range(3):
        (tmp_path / f"page{i}.js").write_text("x\n")
    hits = [Hit("opengrep", "sf-js-xss", f"page{i}.js", 1) for i in range(3)]
    for run in ("run_bandit", "run_eslint", "run_own"):
        monkeypatch.setattr(cp, run, lambda *a, **k: tools.RunOut())
    monkeypatch.setattr(cp, "run_opengrep", lambda *a, **k: tools.RunOut(hits=hits))
    out = cp.scan(tmp_path, REPO, SHA, [], [], tmp_path)
    assert len(out.findings) == 1
    assert out.scanners[cp.CATEGORY_LINE].startswith("2 more files found but not listed")
    assert out.keep_open("code.pattern.xss", {"tool": "opengrep", "file": "page2.js"})
    assert code_scan_notes({"patterns": out.stats}) == [
        "2 files with HTML output not escaped were found but not listed: only the worst 1 of 3 "
        "is shown as issues."
    ]


def test_an_old_result_without_titles_still_gets_its_note() -> None:
    old = {"patterns": {"categories": {"xss": {"found": 23, "shown": 20}, "sql": "broken"}}}
    assert code_scan_notes(old) == [
        "3 files with xss were found but not listed: only the worst 20 of 23 are shown as issues."
    ]
