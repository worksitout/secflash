"""Tests for the three file readers the code scan runs together (code_more): their lines in the
scanners list, what stays open, and the scan notes naming files one of them could not read.

Uses: worker.jobs.code_more, core.scan_notes. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.scan_notes import code_scan_notes
from worker.jobs import code_mcp_text, code_models, code_more, code_pipelines


def test_nothing_to_read(tmp_path: Path) -> None:
    (tmp_path / "repo").mkdir()
    (tmp_path / "work").mkdir()
    (tmp_path / "repo" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    got = code_more.scan(tmp_path / "repo", "acme/x", "abc", [], [], tmp_path / "work")
    assert got.scanners == {
        "model files": "no model files",
        "ci pipelines": "no pipeline files",
        "mcp tool text": "no MCP tool text",
    }
    assert got.findings == [] and got.unread() == {}
    # Each reader ran and saw nothing: an old issue of theirs is fixed, not kept open.
    assert not got.keep_open("code.model.dangerous", {"file": "m.pkl"})
    assert not got.keep_open("code.pipeline.injection", {"file": ".gitlab-ci.yml"})
    assert not got.keep_open("code.mcp_text.data", {"file": "server.py"})


def test_tools_missing_keep_their_issues(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "work").mkdir()
    (root / "m.pkl").write_bytes(b"\x80\x02N.")
    (root / ".gitlab-ci.yml").write_text("job:\n  script: [make]\n", encoding="utf-8")
    (root / ".mcp.json").write_text(
        json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}}),
        encoding="utf-8",
    )
    (root / "broken.py").write_text("import mcp\ndef (:\n", encoding="utf-8")
    monkeypatch.setattr(code_models, "python", lambda: None)
    monkeypatch.setattr(code_pipelines.shutil, "which", lambda name: None)
    monkeypatch.setattr(code_mcp_text.shutil, "which", lambda name: None)
    got = code_more.scan(root, "acme/x", "abc", [], [], tmp_path / "work")
    assert set(got.scanners.values()) == {"not installed"}
    for check_id in ("code.model.x", "code.pipeline.x", "code.mcp_text.x"):
        assert got.keep_open(check_id, {})
    assert not got.keep_open("code.workflow.x", {})
    assert got.unread() == {"mcp tool text": 1}
    notes = code_scan_notes({"text_unread": got.unread()})
    assert notes == [
        "1 file was not read by the MCP tool text check: too big, not readable or past the "
        "file limit."
    ]
