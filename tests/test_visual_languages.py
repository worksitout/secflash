"""Tests for Code read on the Visuals page (pure, no database): the files the newest code scan read
per language, the most first, each with its share and the tools that ran on it; a tool that
failed or was not installed is not named; a scan from before the counts, or none, is empty.
Uses: pytest, app.services.visual_languages. Used by: pytest.
"""

from app.services.visual_languages import code_read


def test_languages_with_share_and_the_tools_that_ran() -> None:
    data = {
        "patterns": {"files": {"js": 60, "python": 30, "go": 10, "ruby": 0}},
        "scanners": {
            "eslint": "ran on 60 files: 2 found",
            "bandit": "ran on 30 files: 0 found",
            "opengrep": "ran on 90 files: 1 found",
            "sfrules": "ran on 90 files: 0 found",
            "gosec": "not installed",
        },
    }
    got = code_read(data)
    assert got["total"] == 100
    assert [(lang["lang"], lang["files"], lang["share"]) for lang in got["languages"]] == [
        ("js", 60, 60.0),
        ("python", 30, 30.0),
        ("go", 10, 10.0),
    ]
    by = {lang["lang"]: lang for lang in got["languages"]}
    assert by["js"]["name"] == "JavaScript/TypeScript"
    assert by["js"]["read_by"] == ["ESLint", "Opengrep", "SecFlash rules"]
    assert by["python"]["read_by"] == ["Bandit", "Opengrep", "SecFlash rules"]
    assert by["go"]["read_by"] == ["Opengrep"]  # gosec was not installed; Opengrep reads Go


def test_nothing_stored_is_empty() -> None:
    assert code_read(None) == {"total": 0, "languages": []}
    assert code_read({"patterns": {"folders": {}}}) == {"total": 0, "languages": []}
