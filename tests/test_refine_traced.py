"""Tests for one Go hole found by gosec and by Opengrep: the traced Opengrep hit wins. A gosec hit
on the line Opengrep reports, or on a line its path passes (the line that builds the SQL text),
is dropped; one on another line, of another kind or in another file stays, and so does
everything when Opengrep traced nothing. The finding keeps the path.
Uses: worker.jobs.code_patterns (refine_traced, to_findings, refine), core.codes. Used by: pytest.
"""

from pathlib import Path

from core.codes import resolve
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns.flow import Flow
from worker.jobs.code_patterns.refine import refine
from worker.jobs.code_patterns.refine_traced import traced_first
from worker.jobs.code_patterns.tools import Hit

REPO, SHA = "me/shop", "abc123def4567890"
PATH = Flow(
    (
        ("source", "api/users.go", 12),
        ("step", "api/users.go", 14),
        ("sink", "api/users.go", 15),
    )
)


def _gosec(rule: str, line: int, file: str = "api/users.go") -> Hit:
    return Hit("gosec", rule, file, line, "MEDIUM", "HIGH")


def test_gosec_gives_way_on_the_lines_opengrep_traced() -> None:
    hits = [
        Hit("opengrep", "sf-go-sql", "api/users.go", 15, flow=PATH),
        _gosec("G202", 14),  # the line that builds the text, which the path passes
        _gosec("G701", 15),  # gosec's own taint rule on the query line
        _gosec("G201", 40),  # another query in the file, not traced
        _gosec("G204", 14),  # a command on a traced line: another kind
        _gosec("G202", 14, "api/orders.go"),  # the same line in another file
    ]
    kept = traced_first(hits)
    assert [(h.tool, h.rule, h.file, h.line) for h in kept] == [
        ("opengrep", "sf-go-sql", "api/users.go", 15),
        ("gosec", "G201", "api/users.go", 40),
        ("gosec", "G204", "api/users.go", 14),
        ("gosec", "G202", "api/orders.go", 14),
    ]


def test_nothing_traced_keeps_every_hit() -> None:
    hits = [_gosec("G202", 14), Hit("opengrep", "sf-go-sql", "api/users.go", 14)]
    assert traced_first(hits) == hits


def test_one_hole_is_one_finding_with_the_path(tmp_path: Path) -> None:
    src = tmp_path / "api" / "users.go"
    src.parent.mkdir()
    src.write_text(
        "package api\n" * 11
        + 'name := r.URL.Query().Get("name")\n\nq := "SELECT * FROM u WHERE n = \'" + name + "\'"\n'
        + "db.Query(q)\n",
        encoding="utf-8",
    )
    hits = [
        Hit("opengrep", "sf-go-sql", "api/users.go", 15, flow=PATH),
        _gosec("G202", 14),
        _gosec("G701", 15),
    ]
    (finding,) = cp.to_findings(refine(tmp_path, hits), REPO, SHA)[0]
    assert finding.check_id == "code.pattern.sql" and resolve(finding.check_id).code == "SF-SEC-704"
    assert finding.evidence["lines"] == [15] and finding.evidence["places"] == 1
    assert finding.evidence["tools"] == ["opengrep"]
    assert [f["line"] for f in finding.evidence["flows"]] == [15]
