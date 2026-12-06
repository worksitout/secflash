"""refine_vb: a VB.NET Opengrep hit whose data starts at a desktop form's text box is dropped; a
Web Forms page's text box keeps it.
Uses: worker.jobs.code_patterns.refine, .tools (Hit), .flow (Flow). Used by: pytest.
"""

from pathlib import Path

from worker.jobs.code_patterns.flow import Flow
from worker.jobs.code_patterns.refine import refine
from worker.jobs.code_patterns.tools import Hit

DESKTOP = """Partial Public Class MainForm
    Inherits Form

    Sub OpenClicked() Handles btnOpen.Click
        Dim lines = File.ReadAllLines(tbSourceFile.Text)
    End Sub
End Class
"""
WEB = """Imports System.Web.UI

Partial Class Download
    Inherits System.Web.UI.Page

    Protected Sub Fetch(sender As Object, e As EventArgs) Handles btnFetch.Click
        Response.WriteFile(txtFileName.Text)
    End Sub
End Class
"""


def _hit(rel: str, line: int) -> Hit:
    flow = Flow(steps=(("source", rel, line), ("sink", rel, line)))
    return Hit("opengrep", "sf-vb-path", rel, line, flow=flow)


def test_a_desktop_text_box_is_not_a_visitor(tmp_path: Path) -> None:
    (tmp_path / "MainForm.vb").write_text(DESKTOP, encoding="utf-8")
    (tmp_path / "Download.aspx.vb").write_text(WEB, encoding="utf-8")
    (tmp_path / "Download.vb").write_text(WEB, encoding="utf-8")
    kept = refine(
        tmp_path, [_hit("MainForm.vb", 5), _hit("Download.aspx.vb", 7), _hit("Download.vb", 7)]
    )
    assert sorted(h.file for h in kept) == ["Download.aspx.vb", "Download.vb"]
