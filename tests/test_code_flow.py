"""Tests for the flow of a code finding: the path Opengrep gives for a taint finding is read as
ordered steps (source, step, sink) of file and line, plus the names the source reads (the cases
are in test_flow_names.py) and no code text, capped per place and per
finding, stored per place in the evidence, and written out as words in the evidence text and the
Markdown export. The recorded output is real Opengrep 1.33.1 output for a sample whose source and
sink both sit inside helper functions. Opengrep 2 writes the path as a tree of steps:
opengrep_flow_v2_recorded.json is real 2.0.0 output for a path through two files (recorded on the
server, 2026-11-19); opengrep_flow_v2.json and the trees built in this file are written by hand
from its output schema, for the step kinds that run did not show. One test runs the real binary
(it skips without one, except in CI).

Uses: worker.jobs.code_patterns, core.code_flow, app.services.report_rows, app.mcptools.export,
tests/fixtures/code_patterns. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from app.mcptools.export import to_markdown
from app.models import Finding
from app.services.report_rows import evidence_text
from core.code_flow import flow_texts
from tests.test_opengrep_rules import REPO, SAMPLES, SHA, _fake_runs, _sample_files, needs_opengrep
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import flow, opengrep_run
from worker.jobs.code_patterns.tools import Hit

RECORDED = Path(__file__).parent / "fixtures" / "code_patterns" / "output" / "opengrep_flow.json"
FILE = "app/run.py"
# request.args (6) -> a variable (7) -> back in the caller (16) -> the call (17) -> the called
# function's parameter (11) -> os.system (12).
STEPS = [("source", 6), ("step", 7), ("step", 16), ("step", 17), ("step", 11), ("sink", 12)]


def _loc(line: int, path: str = "a.py") -> dict[str, Any]:
    return {"path": path, "start": {"line": line, "col": 1}, "end": {"line": line, "col": 9}}


def _trace(source: int, between: list[int], sink: int) -> dict[str, Any]:
    return {
        "taint_source": ["CliLoc", [_loc(source), "request.args"]],
        "intermediate_vars": [{"location": _loc(n), "content": "v"} for n in between],
        "taint_sink": ["CliLoc", [_loc(sink), "run(v)"]],
    }


def _lines(found: flow.Flow | None) -> list[tuple[str, int]]:
    assert found is not None
    return [(kind, line) for kind, _, line in found.steps]


def _recorded_hits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[Hit]:
    _fake_runs(monkeypatch, json.loads(RECORDED.read_text(encoding="utf-8")))
    res = opengrep_run.run_opengrep(tmp_path, [FILE], tmp_path)
    assert res is not None
    return res.hits


# --- reading the path --------------------------------------------------------------------------


def test_recorded_path_is_read_in_the_order_the_data_moves(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    by_line = {h.line: h for h in _recorded_hits(tmp_path, monkeypatch)}
    assert _lines(by_line[12].flow) == STEPS
    assert by_line[12].flow is not None
    assert {file for _, file, _ in by_line[12].flow.steps} == {FILE}  # not Opengrep's app\run.py
    # Source and sink on one line: a path of one line, traced all the same (rating.py sees it).
    assert _lines(by_line[21].flow) == [("source", 21), ("sink", 21)]


def test_a_place_named_twice_is_one_step() -> None:
    # A parameter is both the source and the first variable; the last variable is the sink's line.
    assert _lines(flow.read_flow(_trace(9, [9, 10, 10, 11], 11), str)) == [
        ("source", 9),
        ("step", 10),
        ("sink", 11),
    ]


def test_long_path_keeps_both_ends_and_counts_the_rest() -> None:
    found = flow.read_flow(_trace(1, list(range(2, 20)), 20), str)
    assert found is not None and len(found.steps) == flow.MAX_STEPS
    assert found.steps[0][0] == "source" and found.steps[-1] == ("sink", "a.py", 20)
    assert found.skipped == 18 - (flow.MAX_STEPS - 2)
    assert found.evidence()["skipped"] == found.skipped


@pytest.mark.parametrize(
    "trace",
    [
        None,
        "request.args",
        {},
        {"taint_source": ["CliLoc", [_loc(1), "x"]]},  # no sink
        {**_trace(1, [2], 3), "taint_sink": ["Other", []]},
        {**_trace(1, [2], 3), "taint_source": ["CliLoc", [{"path": "a.py"}, "x"]]},
        {**_trace(1, [2], 3), "intermediate_vars": [{"content": "v"}]},
        _trace(0, [2], 3),
    ],
)
def test_unknown_shape_gives_no_flow(trace: Any) -> None:
    assert flow.read_flow(trace, str) is None


# --- the tree of steps Opengrep 2 writes ---------------------------------------------------------
# REAL_V2 is output of a real 2.0.0 run. Everything else here follows Opengrep 2.0.0's output
# schema (semgrep_output_v1.atd at tag v2.0.0), read as documentation, not output of a run.

RECORDED_V2 = RECORDED.with_name("opengrep_flow_v2.json")
REAL_V2 = RECORDED.with_name("opengrep_flow_v2_recorded.json")


def test_real_opengrep_2_output_is_read_across_two_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = json.loads(REAL_V2.read_text(encoding="utf-8"))
    assert report["version"] == "2.0.0" and "Recorded from a real" in report["_note"]
    assert isinstance(report["results"][0]["extra"]["dataflow_trace"], list)
    _fake_runs(monkeypatch, report)
    res = opengrep_run.run_opengrep(tmp_path, ["app/shell.py"], tmp_path)
    assert res is not None and not res.narrowed and not res.errors and not res.unread
    assert [(h.rule, h.file, h.line) for h in res.hits] == [("sf-py-shell", "app/shell.py", 5)]
    # request.form and the variable it lands in are both on line 10: one step.
    assert res.hits[0].flow is not None and list(res.hits[0].flow.steps) == [
        ("source", "app/views.py", 10),
        ("step", "app/views.py", 11),
        ("step", "app/shell.py", 4),
        ("sink", "app/shell.py", 5),
    ]
    # The source's own code is request.form (no key): the variable it lands in names it.
    found = res.hits[0].flow
    assert found is not None and found.names == ("host",) and found.route == ""
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)
    assert [f.check_id for f in findings] == ["code.pattern.shell"]
    assert findings[0].evidence["flows"][0]["steps"][0]["names"] == ["host"]
    stored = json.dumps(findings[0].model_dump())
    assert "ping -c 1" not in stored and "request.form" not in stored  # no code text kept
    assert "run_tool" not in stored  # a call's code is a function's name, never the data's


def _step(kind: str, line: int, *children: dict[str, Any], path: str = "a.py") -> dict[str, Any]:
    return {"kind": kind, "location": _loc(line, path), "content": "x", "children": [*children]}


def test_the_schemas_own_example_is_read_in_the_order_the_data_moves() -> None:
    # The example in the schema's comment: foo() returns source() (line 2) and is called on
    # line 7; x and y carry it (7, 8); bar(y) on line 9 hands it to sink(v) on line 5.
    trace = [
        _step("source_in_call", 7, _step("source", 2), _step("return", 2)),
        _step("through", 7),
        _step("through", 8),
        _step("sink_in_call", 9, _step("parameter", 4), _step("sink", 5)),
    ]
    assert _lines(flow.read_flow(trace, str)) == [
        ("source", 2),
        ("step", 7),
        ("step", 8),
        ("step", 9),
        ("step", 4),
        ("sink", 5),
    ]


def test_a_path_through_another_file_keeps_each_steps_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    text = RECORDED_V2.read_text(encoding="utf-8")
    assert "NOT recorded from a real run" in text and "hunter2-secret" in text
    _fake_runs(monkeypatch, json.loads(text))
    res = opengrep_run.run_opengrep(tmp_path, ["app/shell.py"], tmp_path)
    assert res is not None and len(res.hits) == 1
    hit = res.hits[0]
    assert (hit.file, hit.line) == ("app/shell.py", 5) and hit.flow is not None
    assert list(hit.flow.steps) == [
        ("source", "app/views.py", 6),
        ("step", "app/views.py", 7),
        ("step", "app/views.py", 8),
        ("step", "app/shell.py", 4),
        ("sink", "app/shell.py", 5),
    ]
    # The step after the source is more than a variable (password = '...'; cmd): no name.
    assert hit.flow.names == ()
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)
    stored = json.dumps(findings[0].model_dump())
    assert "hunter2-secret" not in stored and "views.py" in stored and "password" not in stored


def test_a_call_the_data_passes_through_is_read_in_place() -> None:
    trace = [
        _step("source", 1),
        _step(
            "through_call", 2, _step("parameter", 10, path="b.py"), _step("return", 11, path="b.py")
        ),
        _step("sink", 3),
    ]
    found = flow.read_flow(trace, str)
    assert found is not None
    assert list(found.steps) == [
        ("source", "a.py", 1),
        ("step", "a.py", 2),
        ("step", "b.py", 10),
        ("step", "b.py", 11),
        ("sink", "a.py", 3),
    ]


def _nested(depth: int) -> dict[str, Any]:
    inner = _step("sink", 99)
    for n in range(depth):
        inner = _step("sink_in_call", 50 + n, inner)
    return inner


@pytest.mark.parametrize(
    "trace",
    [
        [],
        [_step("source", 1)],  # no sink: Opengrep leaves out an end with no place in a file
        [_step("through", 2), _step("sink", 3)],  # no source
        [_step("sink", 3), _step("source", 1)],
        [_step("source", 1), "sink"],
        [_step("source", 1), {"kind": "sink", "content": "x", "children": []}],
        [_step("source", 1), {**_step("sink", 3), "children": "x"}],
        [_step("source", 0), _step("sink", 3)],
        [_step("source", 1), _nested(flow.MAX_DEPTH + 2)],
        [_step("source", 1), *[_step("through", n) for n in range(2, 600)], _step("sink", 900)],
    ],
)
def test_unknown_tree_gives_no_flow(trace: Any) -> None:
    assert flow.read_flow(trace, str) is None


def test_source_and_sink_on_one_line_is_a_flow_of_one_line() -> None:
    """query(`... ${req.body.email}`): the request is read inside the call itself."""
    assert _lines(flow.read_flow([_step("source", 4), _step("sink", 4)], str)) == [
        ("source", 4),
        ("sink", 4),
    ]
    assert _lines(flow.read_flow(_trace(4, [4], 4), str)) == [("source", 4), ("sink", 4)]


# --- what a finding stores -----------------------------------------------------------------------


def test_finding_stores_locations_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "hunter2-secret" in RECORDED.read_text(encoding="utf-8")  # the path quotes the code
    findings, _, _ = cp.to_findings(_recorded_hits(tmp_path, monkeypatch), REPO, SHA)
    assert [f.check_id for f in findings] == ["code.pattern.shell"]
    ev = findings[0].evidence
    assert ev["lines"] == [12, 21]
    assert ev["flows"] == [
        {"line": 12, "steps": [{"kind": k, "file": FILE, "line": n} for k, n in STEPS]},
        {"line": 21, "steps": [{"kind": k, "file": FILE, "line": 21} for k in ("source", "sink")]},
    ]
    stored = json.dumps(findings[0].model_dump())
    assert "hunter2-secret" not in stored and "raw_name" not in stored


def test_places_without_a_flow_and_the_cap() -> None:
    found = flow.read_flow(_trace(1, [2], 3), str)
    hits = [Hit("opengrep", "sf-py-shell", "a.py", n, flow=found) for n in range(1, 16)]
    hits.append(Hit("bandit", "B605", "a.py", 40, "MEDIUM", "HIGH"))
    findings, _, _ = cp.to_findings(hits, REPO, SHA)
    ev = findings[0].evidence
    assert 40 in ev["lines"] and len(ev["flows"]) == cp.MAX_FLOWS
    assert [f["line"] for f in ev["flows"]] == list(range(1, cp.MAX_FLOWS + 1))
    only_bandit, _, _ = cp.to_findings(hits[-1:], REPO, SHA)
    assert "flows" not in only_bandit[0].evidence


# --- as words ------------------------------------------------------------------------------------

EVIDENCE = {
    "file": FILE,
    "lines": [12, 21],
    "flows": [
        {
            "line": 12,
            "steps": [
                {"kind": "source", "file": FILE, "line": 6},
                {"kind": "step", "file": FILE, "line": 7},
                {"kind": "sink", "file": FILE, "line": 12},
            ],
            "skipped": 2,
        }
    ],
}


def test_evidence_text_writes_the_flow_out() -> None:
    finding = Finding(source="code_scan", check_id="code.pattern.shell", evidence=EVIDENCE)
    text = evidence_text(finding)
    assert (
        "flow to line 12:\n"
        "  Comes in: app/run.py:6\n"
        "  Passes through: app/run.py:7\n"
        "  Ends up: app/run.py:12\n"
        "  (2 more steps not listed)"
    ) in text
    assert "flows" not in text and '"kind"' not in text


def test_markdown_export_lists_the_flow() -> None:
    issue = {
        "severity": "high",
        "title": "Shell command in app/run.py:12",
        "category": "code",
        "code": "SF-SEC-706",
        "location": "me/shop/app/run.py",
        "evidence": EVIDENCE,
    }
    report = {
        "app": {"name": "Shop", "url": "https://shop.example"},
        "scan": {"id": 1},
        "scores": {},
        "fix_first": [],
        "open": [issue, {**issue, "title": "No flow", "evidence": {"lines": [3]}}],
        "fixed_in_scan": [],
    }
    md = to_markdown(report)
    assert (
        "Flow to line 12:\n\n"
        "1. Comes in: `app/run.py:6`\n"
        "2. Passes through: `app/run.py:7`\n"
        "3. Ends up: `app/run.py:12`\n\n"
        "2 more steps not listed."
    ) in md
    assert md.count("Flow to line") == 1


def test_malformed_stored_flows_are_skipped() -> None:
    assert flow_texts(None) == [] and flow_texts({"flows": "x"}) == []
    assert flow_texts({"flows": [1, {"steps": "x"}, {"steps": [{"kind": "other"}]}]}) == []


# --- the real binary -----------------------------------------------------------------------------


@needs_opengrep
def test_real_run_gives_flows_inside_one_file_and_across_two(tmp_path: Path) -> None:
    res = opengrep_run.run_opengrep(SAMPLES, _sample_files(), tmp_path)
    assert res is not None
    flows = {(h.file, h.line): h.flow for h in res.hits if h.flow}
    assert flows
    for (file, _), found in flows.items():
        # A two-file sample's path starts in its controller; every other one stays in its file.
        other = file.replace("_split_service", "_split_controller")
        want = {file, other} if "_split_service" in file else {file}
        assert {step_file for _, step_file, _ in found.steps} == want, file
        assert found.steps[0][0] == "source" and found.steps[-1][0] == "sink"
    # The route's req.params (20) goes into byName's parameter (15) and into the SQL text (16).
    assert _lines(flows[("js/sql_vulnerable_express.js", 16)]) == [
        ("source", 20),
        ("step", 15),
        ("sink", 16),
    ]
