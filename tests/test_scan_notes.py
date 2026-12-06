"""Tests for what a code scan says it could not read (core.scan_notes): a pattern scan of a repo
with languages no tool reads, and one cut by the file cap, yields plain sentences; a scan that
read everything yields none; the other caps each give one sentence; the report's Code subgroup
and the results answer carry the notes, the latter only for the code scan.
Uses: core.scan_notes, worker.jobs.code_patterns, app.schemas.scans, app.services.report_groups.
Used by: pytest.
"""

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from app.models import App, Scan
from app.schemas.scans import CheckResultOut
from app.services.report_groups import CODE_SUBGROUP, Ctx, build_groups
from app.services.report_runs import DONE, FAILED, Outcome
from core.scan_notes import code_scan_notes, result_notes
from worker.jobs import code_patterns
from worker.jobs.code_patterns import files, tools


def _quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    for run in ("run_bandit", "run_eslint", "run_opengrep"):
        monkeypatch.setattr(code_patterns, run, lambda *a, **k: tools.RunOut())


def test_unread_languages_become_one_sentence_each(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Every language the scan meets is read today: two stand-ins no tool reads.
    monkeypatch.setattr(files, "OTHER_LANGS", {"Fortran": (".f90",), "COBOL": (".cob",)})
    for i in range(412):
        (tmp_path / f"model{i}.f90").write_text("x = 1\n")
    for i in range(6):
        (tmp_path / f"page{i}.cob").write_text("x\n")
    (tmp_path / "app.py").write_text("x = 1\n")
    _quiet(monkeypatch)
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    assert code_scan_notes({"patterns": out.stats}) == [
        "412 Fortran files were not checked for risky code patterns: SecFlash's pattern checks "
        "don't read Fortran yet.",
        "6 COBOL files were not checked for risky code patterns: SecFlash's pattern checks "
        "don't read COBOL yet.",
    ]


def test_file_cap_says_how_many_were_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tools, "MAX_FILES", 4)
    for i in range(7):
        (tmp_path / f"view{i}.ts").write_text("export const x = 1\n")
    _quiet(monkeypatch)
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    assert out.stats["cut"] == {"js": 3}
    assert code_scan_notes({"patterns": out.stats}) == [
        "Only the first 4 JavaScript/TypeScript files were checked for risky code patterns; "
        "the other 3 were left out."
    ]
    big = {"patterns": {"files": {"js": 6000}, "cut": {"js": 1240}}}
    assert code_scan_notes(big) == [
        "Only the first 6,000 JavaScript/TypeScript files were checked for risky code patterns; "
        "the other 1,240 were left out."
    ]


def test_nothing_is_said_when_everything_was_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("x = 1\n")
    _quiet(monkeypatch)
    out = code_patterns.scan(tmp_path, "me/shop", "abc", [], [], tmp_path)
    whole = {
        "patterns": out.stats,
        "not_read": [],
        "not_read_total": 0,
        "not_checked": [],
        "routes": {"endpoints": [], "files": 3, "capped": False, "files_left_out": 0},
        "package_use": None,
        "text_unread": {},
    }
    assert code_scan_notes(whole) == []
    assert code_scan_notes({}) == []
    assert code_scan_notes(None) == []
    # A result stored before the scan kept any of this, or one of an unexpected shape.
    assert code_scan_notes({"patterns": None, "routes": [], "not_checked": "x"}) == []


def test_many_languages_share_the_last_line() -> None:
    langs = {"Ruby": 90, "PHP": 80, "Java": 70, "Kotlin": 60, "Rust": 50, "Lua": 9, "Perl": 1}
    notes = code_scan_notes({"patterns": {"uncovered": langs}})
    assert len(notes) == 6
    assert notes[0].startswith("90 Ruby files were not checked")
    assert notes[-1] == (
        "10 files in 2 more languages (Lua, Perl) were not checked for risky code patterns either."
    )


def test_the_other_caps_each_give_a_sentence() -> None:
    data = {
        "patterns": {"opengrep": {"stopped": "time cap"}},
        "not_read_total": 5,
        "not_checked": [{"folder": d, "why": "no lockfile"} for d in (".", "web", "api", "docs")],
        "routes": {
            "endpoints": [{"method": "GET", "path": "/a"}] * 500,
            "files": 5000,
            "capped": True,
            "files_left_out": 320,
            "routes_left_out": 12,
        },
        "package_use": {"capped": True, "max_files": 20000},
        "text_unread": {"code rules": 214, "mobile app": 1, "agent config": 0},
    }
    assert code_scan_notes(data) == [
        "The data-flow pattern checks stopped early at their time cap, so some files were not "
        "checked by them.",
        "The packages in 5 folders were not checked for known holes, because they have no "
        "lockfile: the repo's top folder, web, api and 2 more.",
        "Only the first 5,000 route files were read for API endpoints; the other 320 were "
        "left out.",
        "Only the first 500 API routes are listed; 12 more were left out.",
        "Only the first 20,000 source files were read to see which packages your code uses, "
        "so no package hole was marked as unused.",
        "214 files were not read by the checks for holes AI coding tools leave: too big, not "
        "readable or past the file limit.",
        "1 file was not read by the mobile app checks: too big, not readable or past the "
        "file limit.",
    ]
    one = {"not_read_total": 1, "not_checked": [{"folder": "web", "why": "no lockfile"}]}
    assert code_scan_notes(one) == [
        "The packages in 1 folder were not checked for known holes, because it has no "
        "lockfile: web."
    ]


def _code_sub(data: dict[str, Any], outcome: Outcome) -> dict[str, Any]:
    """The report's Code subgroup for a scan whose code scan stored `data`."""
    ctx = Ctx(
        app=cast(App, SimpleNamespace(id=1, repo="me/shop")),
        scan=cast(Scan, SimpleNamespace(id=1)),
        outcomes={"code_scan": outcome},
        results={"code_scan": data},
        rows=[],
        scores={},
    )
    security = next(g for g in build_groups(ctx, None) if g["key"] == "security")
    return next(s for s in security["subgroups"] if s["number"] == CODE_SUBGROUP)


def test_report_code_subgroup_carries_the_notes() -> None:
    data = {"patterns": {"files": {"js": 6000}, "cut": {"js": 1240}, "uncovered": {"Ruby": 412}}}
    done = Outcome(DONE, "Done", "")
    assert _code_sub(data, done)["notes"] == code_scan_notes(data)
    assert len(_code_sub(data, done)["notes"]) == 2
    assert _code_sub({"patterns": {"files": {"js": 12}}}, done)["notes"] == []
    # A code scan that couldn't run read nothing: its outcome says why, no notes beside it.
    failed = Outcome(FAILED, "Couldn't run", "The check didn't finish.")
    assert _code_sub(data, failed)["notes"] == []


def test_results_answer_carries_the_notes_for_the_code_scan_only() -> None:
    data = {"patterns": {"uncovered": {"Elixir": 9}}}
    assert result_notes("headers", data) == []
    at = datetime(2026, 11, 16, tzinfo=UTC)
    row = CheckResultOut(source="code_scan", data=data, at=at, scan_id=1)
    assert row.model_dump()["notes"] == [
        "9 Elixir files were not checked for risky code patterns: SecFlash's pattern checks "
        "don't read Elixir yet."
    ]
    other = CheckResultOut(source="headers", data=data, at=at, scan_id=1)
    assert other.model_dump()["notes"] == []
