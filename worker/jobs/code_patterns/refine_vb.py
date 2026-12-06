"""Drops an Opengrep VB.NET hit whose data starts at a text box (txtName.Text, tbFile.Text) in a
desktop form: the vb-* rules take such a box for a Web Forms field a visitor fills in, but in a
Windows Forms app it is the person at the keyboard. A Web Forms code-behind (.aspx.vb, .ascx.vb,
.master.vb) or a file that uses System.Web keeps the hit.
Uses: re, .tools (Hit). Used by: .refine.
"""

import re
from pathlib import Path

from worker.jobs.code_patterns.tools import Hit

_BOX = re.compile(r"\b(?:txt|tb)[A-Z0-9_]\w*\s*\.\s*Text\b")
_WEB_FILE = re.compile(r"(?i)\.(?:aspx|ascx|master|asmx|ashx)\.vb$")
_WEB_TEXT = re.compile(
    r"\bSystem\.Web\b|\bInherits\s+(?:System\.Web\.UI\.)?(?:Page|UserControl|MasterPage)\b"
)


def desktop_box(root: Path, hit: Hit, texts: dict[str, list[str]]) -> bool:
    """The hit's data comes from a text box of a desktop form."""
    if not hit.rule.startswith("sf-vb-") or hit.flow is None or not hit.flow.steps:
        return False
    _kind, file, line = hit.flow.steps[0]
    if _WEB_FILE.search(file):
        return False
    if file not in texts:
        try:
            texts[file] = (root / file).read_text(encoding="utf-8", errors="replace").split("\n")
        except OSError:
            texts[file] = []
    text = texts[file]
    if not 0 < line <= len(text) or not _BOX.search(text[line - 1]):
        return False
    return not _WEB_TEXT.search("\n".join(text))
