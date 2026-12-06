"""Tests for check_file's Opengrep part (worker.jobs.file_opengrep), without the database: which
files it applies to (the code scan's language list and prefilter), how one run's hits become rows
with the code scan's codes and ratings (SQL text from req.body in a JS route, an Express exec with
request input, a TS exec reached through a helper), the careful versions passing quietly, the caps,
and the worker handler taking the text out of the job before it runs. Opengrep isn't installed on
every machine, so the runs are faked here (the report it writes, as opengrep_run reads it); the
real-run test at the end runs where Opengrep is (the worker image) and is skipped elsewhere.
Uses: worker.jobs (file_opengrep, check_text, code_patterns.opengrep_run). Used by: pytest.
"""

import json
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from worker import queue
from worker.jobs import check_text, file_opengrep
from worker.jobs.code_patterns import opengrep_run

SQL_BAD = (
    "const express = require('express')\n"
    "const { Pool } = require('pg')\n"
    "const pool = new Pool()\n"
    "const app = express()\n"
    "app.post('/users', async (req, res) => {\n"
    "  const rows = await pool.query(`SELECT * FROM users WHERE name = '${req.body.name}'`)\n"
    "  res.json(rows.rows)\n"
    "})\n"
)
SQL_OK = SQL_BAD.replace(
    "pool.query(`SELECT * FROM users WHERE name = '${req.body.name}'`)",
    "pool.query('SELECT * FROM users WHERE name = $1', [req.body.name])",
)
EXEC_BAD = (
    "const express = require('express')\n"
    "const { exec } = require('child_process')\n"
    "const app = express()\n"
    "app.post('/convert', (req, res) => {\n"
    "  exec('convert ' + req.body.name + ' out.png', (err) => res.send(err ? 'no' : 'ok'))\n"
    "})\n"
)
EXEC_OK = (
    "const express = require('express')\n"
    "const { execFile } = require('child_process')\n"
    "const app = express()\n"
    "app.post('/convert', (req, res) => {\n"
    "  const name = String(req.body.name).replace(/[^a-z0-9]/gi, '')\n"
    "  execFile('convert', [name, 'out.png'], (err) => res.send(err ? 'no' : 'ok'))\n"
    "})\n"
)
EXEC_HELPER_TS = (
    "import express, { Request, Response } from 'express'\n"
    "import { exec } from 'child_process'\n"
    "const app = express()\n"
    "function run(cmd: string): void {\n"
    "  exec(cmd)\n"
    "}\n"
    "app.post('/thumb', (req: Request, res: Response) => {\n"
    "  run('convert ' + req.body.file)\n"
    "  res.send('ok')\n"
    "})\n"
)


def _loc(path: str, line: int) -> dict[str, Any]:
    return {"path": path, "start": {"line": line, "col": 1}, "end": {"line": line, "col": 9}}


def _hit(rule: str, path: str, sink: int, source: int | None = None) -> dict[str, Any]:
    """One result the way Opengrep writes it (1.x trace shape), request data at `source`."""
    trace = {
        "taint_source": ["CliLoc", [_loc(path, source or sink), "req.body"]],
        "intermediate_vars": [],
        "taint_sink": ["CliLoc", [_loc(path, sink), "the call"]],
    }
    return {
        "check_id": rule,
        "path": path,
        "start": {"line": sink},
        "extra": {"lines": "quoted source", "dataflow_trace": trace},
    }


def _fake_opengrep(monkeypatch: pytest.MonkeyPatch, result: object) -> list[dict[str, Any]]:
    """Opengrep "installed", each run writing `result` (a report dict) or raising it."""
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(file_opengrep.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake(
        cmd: list[str], cwd: Path, env: object, output: Path, limit: float, memory_mb: int = 0
    ) -> tuple[int, int]:
        target = cwd / cmd[-1]
        calls.append(
            {"cmd": cmd, "limit": limit, "memory": memory_mb, "text": target.read_text("utf-8")}
        )
        if isinstance(result, BaseException):
            raise result
        output.write_text(json.dumps(result), encoding="utf-8")
        return 0, 80

    monkeypatch.setattr(opengrep_run, "_run_capped", fake)
    return calls


def _codes(rows: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {(r["code"], r["severity"]) for r in rows}


# --- Which files it applies to ---------------------------------------------------------------


def test_it_applies_to_the_files_the_code_scan_hands_opengrep() -> None:
    for text in (SQL_BAD, SQL_OK, EXEC_BAD, EXEC_OK):
        assert file_opengrep.wanted("src/server.js", text) == file_opengrep.RUN
    assert file_opengrep.wanted("src/thumb.ts", EXEC_HELPER_TS) == file_opengrep.RUN
    # Read by Opengrep, but no rule could fire in it read alone: nothing is queued.
    assert file_opengrep.wanted("src/util.js", "export const add = (a, b) => a + b\n") == "clean"
    # Go and Java are read by Opengrep since 2026-11-26; these two hold nothing a rule could hit.
    assert file_opengrep.wanted("main.go", "package main\n") == "clean"
    assert file_opengrep.wanted("src/App.java", "class App {}\n") == "clean"
    # Languages Opengrep doesn't read, minified bundles and third-party copies.
    assert file_opengrep.wanted("index.zig", "const a = 1;\n") == ""
    assert file_opengrep.wanted("src/App.vue", EXEC_BAD) == ""
    assert file_opengrep.wanted("public/app.js", "var a=1;" * 2000) == ""


def test_the_job_kind_is_taken_first_and_only_by_the_light_worker() -> None:
    from worker import light
    from worker import main as worker_main

    assert file_opengrep.KIND in queue.FIRST_KINDS
    assert file_opengrep.KIND in light.LIGHT_KINDS
    assert file_opengrep.KIND in worker_main.LIGHT_ONLY
    assert file_opengrep.WAIT_S <= 25 and file_opengrep.RUN_LIMIT_S < file_opengrep.WAIT_S


# --- One run ---------------------------------------------------------------------------------


def test_sql_from_req_body_is_the_code_scans_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_opengrep(
        monkeypatch, {"results": [_hit("sf-js-sql", "src/routes/users.js", 6)], "errors": []}
    )
    out = file_opengrep.check("src/routes/users.js", SQL_BAD)
    assert out["ran"] is True
    # Request data traced into SQL in production code: critical, as the code scan rates it.
    assert _codes(out["findings"]) == {("SF-SEC-704", "critical")}
    (row,) = out["findings"]
    assert row["line"] == 6 and "quoted source" not in json.dumps(out)
    (call,) = calls
    assert call["text"] == SQL_BAD and call["cmd"][-1] == "src/routes/users.js"
    assert call["memory"] == file_opengrep.MEMORY_MB
    assert "--enable-interfile" not in call["cmd"]  # one file: data followed within it
    assert call["cmd"][call["cmd"].index("--max-memory") + 1] == str(file_opengrep.MEMORY_MB)
    # Only the JS/TS rule files of our own folder are loaded.
    configs = [call["cmd"][i + 1] for i, a in enumerate(call["cmd"]) if a == "--config"]
    assert configs and all(Path(c).name.startswith("js-") for c in configs)
    assert all(Path(c).parent == opengrep_run.OPENGREP_RULES for c in configs)


def test_each_language_loads_only_its_own_rule_files() -> None:
    names = {
        rel: {p.name for p in file_opengrep.rule_files(rel)}
        for rel in ("a.ts", "a.py", "a.cs", "a.c", "a.ex", "a.clj", "a.rb")
    }
    for rel, prefix in (("a.ts", "js-"), ("a.py", "py-"), ("a.cs", "cs-"), ("a.c", "c-")):
        assert names[rel] and all(n.startswith(prefix) for n in names[rel]), rel
    assert "js-sql.yaml" in names["a.ts"] and "js-shell.yaml" in names["a.ts"]
    # Every rule file of the folder belongs to one language the check can pick.
    every = {p.name for p in opengrep_run.OPENGREP_RULES.glob("*.yaml")}
    langs = ("a.js", "a.py", "a.rb", "a.php", "a.ex", "a.cs", "a.rs", "a.dart", "a.scala")
    langs += ("a.lua", "a.c", "a.vb", "a.clj", "a.cls", "a.swift", "a.cr", "a.r", "a.go")
    langs += ("a.java", "a.kt")
    assert every == {p.name for rel in langs for p in file_opengrep.rule_files(rel)}


def test_an_express_exec_and_a_ts_exec_through_a_helper(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_opengrep(monkeypatch, {"results": [_hit("sf-js-shell", "src/convert.js", 5)]})
    assert _codes(file_opengrep.check("src/convert.js", EXEC_BAD)["findings"]) == {
        ("SF-SEC-706", "critical")
    }
    # The helper: request data at line 8, the exec at line 5.
    _fake_opengrep(monkeypatch, {"results": [_hit("sf-js-shell", "src/thumb.ts", 5, 8)]})
    out = file_opengrep.check("src/thumb.ts", EXEC_HELPER_TS)
    assert _codes(out["findings"]) == {("SF-SEC-706", "critical")}


def test_the_careful_versions_stay_quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_opengrep(monkeypatch, {"results": [], "errors": []})
    for path, text in (("src/users.js", SQL_OK), ("src/convert.js", EXEC_OK)):
        assert file_opengrep.check(path, text) == {"ran": True, "findings": []}
        # Nor do the line rules that already ran in the request find anything in them.
        assert check_text.check(path, text).findings == []


def test_a_test_file_is_rated_as_the_code_scan_rates_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_opengrep(monkeypatch, {"results": [_hit("sf-js-sql", "tests/users.test.js", 6)]})
    # A test file doesn't rise to critical: the pattern's own level stays.
    assert _codes(file_opengrep.check("tests/users.test.js", SQL_BAD)["findings"]) == {
        ("SF-SEC-704", "medium")
    }


def test_caps_and_failures_say_it_did_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    cases: list[tuple[BaseException, str]] = [
        (opengrep_run._OverMemory(), "memory cap"),
        (subprocess.TimeoutExpired("opengrep", 1), "time cap"),
        (RuntimeError("opengrep exited 2: quoted source"), "failed"),
    ]
    for exc, why in cases:
        _fake_opengrep(monkeypatch, exc)
        out = file_opengrep.check("src/users.js", SQL_BAD)
        assert out == {"ran": False, "why": why}
    monkeypatch.setattr(file_opengrep.shutil, "which", lambda name: None)
    assert file_opengrep.check("src/users.js", SQL_BAD) == {"ran": False, "why": "not installed"}


def test_a_file_opengrep_couldnt_parse_keeps_what_it_found(monkeypatch: pytest.MonkeyPatch) -> None:
    report = {
        "results": [_hit("sf-js-sql", "src/users.js", 6)],
        "errors": [{"path": "src/users.js", "type": "Syntax error", "message": "quoted"}],
    }
    _fake_opengrep(monkeypatch, report)
    out = file_opengrep.check("src/users.js", SQL_BAD)
    assert out["ran"] is False and out["why"] == "unreadable" and len(out["findings"]) == 1


def test_a_path_cant_step_outside_the_temporary_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_opengrep(monkeypatch, {"results": []})
    file_opengrep.check("../../etc/x.js", SQL_BAD)
    assert calls[0]["cmd"][-1] == "etc/x.js"


# --- The worker handler ----------------------------------------------------------------------


class _Db:
    def __init__(self, job: SimpleNamespace) -> None:
        self.job = job
        self.payloads: list[dict[str, Any]] = []

    def commit(self) -> None:
        self.payloads.append(dict(self.job.payload))


def test_the_handler_takes_the_text_out_before_it_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, Any]] = []
    job = SimpleNamespace(
        payload={"path": "src/users.js", "text": SQL_BAD, "until": time.time() + 20}
    )
    db = _Db(job)

    def fake_check(rel: str, text: str, limit: float) -> dict[str, Any]:
        seen.append({"stored": list(db.payloads), "limit": limit, "text": text})
        return {"ran": True, "findings": [{"code": "SF-SEC-704"}]}

    monkeypatch.setattr(file_opengrep, "check", fake_check)
    file_opengrep.run_job(db, job)  # type: ignore[arg-type]
    (call,) = seen
    assert call["text"] == SQL_BAD and call["limit"] <= file_opengrep.RUN_LIMIT_S
    # Committed without the text before the run started.
    assert call["stored"] and all("text" not in p for p in call["stored"])
    assert "text" not in job.payload and job.payload["result"]["ran"] is True


def test_a_job_taken_too_late_or_broken_is_not_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(file_opengrep, "check", lambda *a: pytest.fail("ran"))
    late = SimpleNamespace(payload={"path": "a.js", "text": "x", "until": time.time() + 0.5})
    file_opengrep.run_job(_Db(late), late)  # type: ignore[arg-type]
    assert late.payload["result"] == {"ran": False, "why": "late"} and "text" not in late.payload
    broken = SimpleNamespace(payload={"path": "a.js", "until": time.time() + 20})
    file_opengrep.run_job(_Db(broken), broken)  # type: ignore[arg-type]
    assert broken.payload["result"] == {"ran": False, "why": "failed"}

    def boom(*_a: object) -> dict[str, Any]:
        raise ValueError("quoted source")

    monkeypatch.setattr(file_opengrep, "check", boom)
    job = SimpleNamespace(payload={"path": "a.js", "text": "x", "until": time.time() + 20})
    file_opengrep.run_job(_Db(job), job)  # type: ignore[arg-type]
    assert job.payload["result"] == {"ran": False, "why": "failed"}


# --- With Opengrep itself (the worker image) -------------------------------------------------


@pytest.mark.skipif(shutil.which("opengrep") is None, reason="Opengrep isn't installed here")
def test_real_opengrep_finds_the_bad_files_and_passes_the_careful_ones() -> None:
    for path, text, code in (
        ("src/users.js", SQL_BAD, "SF-SEC-704"),
        ("src/convert.js", EXEC_BAD, "SF-SEC-706"),
        ("src/thumb.ts", EXEC_HELPER_TS, "SF-SEC-706"),
    ):
        out = file_opengrep.check(path, text)
        assert out["ran"] and code in {r["code"] for r in out["findings"]}, (path, out)
    for path, text in (("src/users.js", SQL_OK), ("src/convert.js", EXEC_OK)):
        assert file_opengrep.check(path, text) == {"ran": True, "findings": []}
