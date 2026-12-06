"""Drops an Opengrep hit in Apex that the file shows cannot carry a visitor's text: a redirect to
"/" followed by a record id (a record's Id field or a variable declared as Id: fifteen or
eighteen letters and digits, which cannot start another host), a redirect whose address went
through the project's own helper that keeps it on the site (getInternalUrlPath, a safe or
relative URL helper), and SOQL or SOSL text whose request value was matched whole against a
pattern before it was pasted in (FILTER_PATTERN.matcher(clause).matches()).
Uses: re, .tools (Hit). Used by: .refine.
"""

import re
from pathlib import Path

from worker.jobs.code_patterns.tools import Hit

# new PageReference('/' + obj.Id), new PageReference('/' + parentId)
_TO_RECORD = re.compile(
    r"(?i)\bnew\s+(?:System\s*\.\s*)?PageReference\s*\(\s*'/'\s*\+\s*(?P<v>[\w.]+)\s*\)"
)
# A helper named for keeping an address on the site, wrapped around the request read.
_SITE_HELPER = re.compile(
    r"(?i)\b(?:get)?(?:internal|relative|local|safe|sanitiz\w*|validat\w*|clean)\w*"
    r"(?:url|uri|path)\w*\s*\("
)
_WHOLE_MATCH = (
    r"(?i)\.\s*matcher\s*\(\s*{n}\s*\)\s*\.\s*matches\s*\(\s*\)"
    r"|\bPattern\s*\.\s*matches\s*\([^;]*?,\s*{n}\s*\)"
)


def _text(root: Path, rel: str, texts: dict[str, list[str]]) -> list[str]:
    if rel not in texts:
        try:
            texts[rel] = (root / rel).read_text(encoding="utf-8").split("\n")
        except (OSError, UnicodeError):
            texts[rel] = []
    return texts[rel]


def _an_id(name: str, text: str) -> bool:
    """obj.Id, or a name declared as Id in the file (a field, a parameter or a variable)."""
    if re.search(r"(?i)\.id$", name):
        return True
    return bool(re.search(rf"(?<![\w.])Id\s+{re.escape(name)}\b", text))


def apex_safe(root: Path, hit: Hit, texts: dict[str, list[str]]) -> bool:
    """The hit is an Apex redirect or query the file shows to be safe (see above)."""
    if hit.rule not in ("sf-apex-redirect", "sf-apex-sql") or not hit.line:
        return False
    lines = _text(root, hit.file, texts)
    if not 0 < hit.line <= len(lines):
        return False
    if hit.rule == "sf-apex-redirect":
        m = _TO_RECORD.search(lines[hit.line - 1])
        if m and _an_id(m["v"], "\n".join(lines)):
            return True
        if hit.flow is None:
            return False
        source = hit.flow.steps[0]
        src_lines = _text(root, source[1], texts)
        return 0 < source[2] <= len(src_lines) and bool(
            _SITE_HELPER.search(src_lines[source[2] - 1])
        )
    if hit.flow is None:
        return False
    # sf-apex-sql: a value pasted in on a step line, matched whole against a pattern above it.
    for _kind, file, line in hit.flow.steps[1:-1]:
        if file != hit.file or not 0 < line <= len(lines):
            continue
        pasted = re.findall(r"\+\s*([A-Za-z_]\w*)\b(?!\s*[.(])", lines[line - 1])
        upto = "\n".join(lines[: line - 1])
        if pasted and all(re.search(_WHOLE_MATCH.format(n=re.escape(n)), upto) for n in pasted):
            return True
    return False
