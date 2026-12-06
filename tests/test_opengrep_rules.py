"""Tests for Opengrep in the code pattern scan: our own rules against their samples (each rule must
catch its vulnerable sample on the marked lines and stay quiet on its safe one), that the rule
files and the rule table agree, that no source text survives into a finding, and that a repo
can't silence a check. The runner's caps are tested with a real child process. Samples live in
tests/fixtures/code_patterns/opengrep; a line that must be caught ends in `expect: <rule id>`.
Tests that need the real binary skip without it, except in CI, where they must run (rule 8).

Uses: worker.jobs.code_patterns, tests/fixtures/code_patterns/opengrep. Used by: pytest.
"""

import json
import os
import re
import shutil
import sys
from pathlib import Path

import pytest

from core.codes import resolve
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import opengrep_run, tools

FIX = Path(__file__).parent / "fixtures" / "code_patterns"
SAMPLES = FIX / "opengrep"
RULES = opengrep_run.OPENGREP_RULES
REPO, SHA = "me/shop", "abc123def4567890"
EXPECT = re.compile(r"expect: ([\w-]+)")
# A rule file's prefix (js-sql.yaml, sf-js-sql) -> its samples' folder and its language in LANGS.
FOLDERS = {
    "js": "js",
    "py": "python",
    "rb": "ruby",
    "php": "php",
    "ex": "elixir",
    "cs": "csharp",
    "rs": "rust",
    "dart": "dart",
    "scala": "scala",
    "lua": "lua",
    "c": "c",
    "vb": "vb",
    "clj": "clojure",
    "apex": "apex",
    "swift": "swift",
    "cr": "crystal",
    "r": "r",
    "go": "go",
    "java": "java",
    "kt": "kotlin",
}
# A samples folder whose files are filed under another language in LANGS (.kt is "java").
LANG_OF_FOLDER = {"kotlin": "java"}

needs_opengrep = pytest.mark.skipif(
    shutil.which("opengrep") is None and not os.environ.get("CI"),
    reason="opengrep not installed (CI and the worker image have it)",
)


def _rule_files() -> list[Path]:
    return sorted(RULES.glob("*.yaml"))


def _sample_files() -> list[str]:
    return sorted(p.relative_to(SAMPLES).as_posix() for p in SAMPLES.rglob("*") if p.is_file())


def _expected() -> set[tuple[str, str, int]]:
    want: set[tuple[str, str, int]] = set()
    for rel in _sample_files():
        for n, line in enumerate((SAMPLES / rel).read_text(encoding="utf-8").splitlines(), 1):
            want |= {(m, rel, n) for m in EXPECT.findall(line)}
    return want


def _sources_block(path: Path) -> str:
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    found = re.search(r"^    pattern-sources:\n(.*?)^    \S", text, re.M | re.S)
    assert found, path.name
    return found.group(1)


# --- the rule files --------------------------------------------------------------------------


def test_rule_files_and_table_agree() -> None:
    ids = {
        m
        for path in _rule_files()
        for m in re.findall(r"^  - id: (\S+)", path.read_text(encoding="utf-8"), re.M)
    }
    assert ids == set(cp.TOOLS["opengrep"])


def test_every_rule_is_a_taint_rule_under_our_licence() -> None:
    for path in _rule_files():
        text = path.read_text(encoding="utf-8")
        assert "SPDX-License-Identifier: MIT" in text, path.name
        assert "mode: taint" in text and "pattern-sinks:" in text, path.name


def test_rules_of_a_language_share_their_sources() -> None:
    """Opengrep's parser has no YAML anchors, so the block is repeated: it must not drift."""
    assert {p.name.split("-")[0] for p in _rule_files()} == set(FOLDERS)
    for lang in FOLDERS:
        blocks = {_sources_block(p) for p in _rule_files() if p.name.startswith(f"{lang}-")}
        assert len(blocks) == 1, lang


def test_every_rule_has_a_vulnerable_and_a_safe_sample() -> None:
    expected = _expected()
    for rule in cp.TOOLS["opengrep"]:
        lang, flow = rule.split("-")[1:]
        folder = FOLDERS[lang]
        marked = {rel for r, rel, _ in expected if r == rule}
        assert marked and all("_vulnerable" in r for r in marked), rule
        assert all(r.startswith(f"{folder}/{flow}_") for r in marked), rule
        safe = list((SAMPLES / folder).glob(f"{flow}_safe*"))
        assert safe, rule
    assert not any("_safe" in rel for _, rel, _ in expected)


def test_each_framework_has_a_sample() -> None:
    names = " ".join(_sample_files())
    for word in (
        *("express", "fastify", "next", "nest", "flask", "django", "fastapi"),
        *("rails", "sinatra", "laravel", "symfony", "phoenix"),
        *("aspnet", "minimal", "webforms"),
        *("axum", "actix", "rocket"),
        *("shelf", "dartfrog", "flutter"),
        *("play", "akka"),
        *("openresty", "lapis"),
        *("cgi", "httplib", "drogon", "crow"),
        *("mvc", "ring", "compojure", "hiccup", "aura", "visualforce"),
        *("vapor", "hummingbird"),
        *("kemal", "lucky", "shiny", "plumber"),
        *("nethttp", "gin", "echo", "fiber", "gorilla", "httprouter", "beego"),
        *("servlet", "spring", "jaxrs", "ktor"),
    ):
        assert word in names


def test_rules_and_categories_have_codes() -> None:
    codes = {r.category for r in cp.TOOLS["opengrep"].values()}
    assert codes == {
        *("sql", "shell", "ssrf", "path", "xss", "exec", "other"),
        *("redirect", "massassign"),  # their own codes since SF-SEC-740 and 742
        "template",  # Go: a template parsed from request data, like gosec's G708
    }
    assert resolve(cp.PREFIX + "redirect").code == "SF-SEC-742"
    assert resolve(cp.PREFIX + "massassign").code == "SF-SEC-740"
    assert resolve(cp.PREFIX + "ssrf").code == "SF-SEC-716"
    assert resolve(cp.PREFIX + "path").code == "SF-SEC-717"
    for category in codes:
        assert resolve(cp.PREFIX + category).code.startswith("SF-SEC-7"), category


def test_the_newer_languages_have_the_same_flows_as_the_older_ones() -> None:
    """Every flow Python and JS/TS have is there for Ruby, PHP, Elixir and C# too, filed under
    the same category, so a finding gets the same code, fix and confidence whatever the language."""
    table = cp.TOOLS["opengrep"]
    for flow in ("sql", "shell", "ssrf", "path", "xss", "deserialize"):
        want = table[f"sf-py-{flow}"].category
        for lang in ("rb", "php", "ex", "cs"):
            assert table[f"sf-{lang}-{flow}"].category == want, (lang, flow)
    for flow in ("code", "redirect"):
        assert table[f"sf-cs-{flow}"].category == table[f"sf-rb-{flow}"].category, flow
    assert {rule for rule in table if rule.startswith("sf-cs-")} == {
        f"sf-cs-{flow}"
        for flow in ("sql", "shell", "code", "deserialize", "ssrf", "path", "xss", "redirect")
    }
    # Rust has every flow but code run from text and unsafe loaders (serde builds plain data).
    assert {rule for rule in table if rule.startswith("sf-rs-")} == {
        f"sf-rs-{flow}" for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect")
    }
    for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect"):
        assert table[f"sf-rs-{flow}"].category == table[f"sf-rb-{flow}"].category, flow
    # Scala has those six and unsafe loaders.
    assert {rule for rule in table if rule.startswith("sf-scala-")} == {
        f"sf-scala-{flow}"
        for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect", "deserialize")
    }
    # Lua has those six and code run from text.
    assert {rule for rule in table if rule.startswith("sf-lua-")} == {
        f"sf-lua-{flow}" for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect", "code")
    }
    # Dart has the same six (jsonDecode builds plain data, and there is no eval).
    assert {rule for rule in table if rule.startswith("sf-dart-")} == {
        f"sf-dart-{flow}" for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect")
    }
    # C and C++: SQL, shell, file paths, outgoing URLs and printf-style formats (other).
    assert {rule for rule in table if rule.startswith("sf-c-")} == {
        f"sf-c-{flow}" for flow in ("sql", "shell", "ssrf", "path", "format")
    }
    for flow in ("sql", "shell", "ssrf", "path"):
        assert table[f"sf-c-{flow}"].category == table[f"sf-rb-{flow}"].category, flow
    assert table["sf-c-format"].category == "other"
    # VB.NET: SQL, commands, file paths, page output and redirects (rules_sol_vb_fs_clj_apex.py).
    assert {rule for rule in table if rule.startswith("sf-vb-")} == {
        f"sf-vb-{flow}" for flow in ("sql", "shell", "path", "xss", "redirect")
    }
    for flow in ("sql", "shell", "path", "xss", "redirect"):
        assert table[f"sf-vb-{flow}"].category == table[f"sf-rb-{flow}"].category, flow
    # Clojure: those five and code read or run from text (read-string, eval).
    assert {rule for rule in table if rule.startswith("sf-clj-")} == {
        f"sf-clj-{flow}" for flow in ("sql", "shell", "code", "path", "xss", "redirect")
    }
    assert table["sf-clj-code"].category == table["sf-rb-code"].category
    # Apex: SOQL and SOSL text and PageReference redirects; no shell, files or eval there.
    assert {rule for rule in table if rule.startswith("sf-apex-")} == {
        "sf-apex-sql",
        "sf-apex-redirect",
    }
    # Swift servers (Vapor, Hummingbird): the same six as Dart.
    assert {rule for rule in table if rule.startswith("sf-swift-")} == {
        f"sf-swift-{flow}" for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect")
    }
    # Go: the same six and a template parsed from request data (rules_go.py).
    assert {rule for rule in table if rule.startswith("sf-go-")} == {
        f"sf-go-{flow}" for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect", "template")
    }
    for flow in ("sql", "shell", "ssrf", "path", "xss", "redirect"):
        assert table[f"sf-go-{flow}"].category == table[f"sf-rb-{flow}"].category, flow
    assert table["sf-go-template"].category == cp.TOOLS["gosec"]["G708"].category
    assert set(cp.TOOL_LANGS["opengrep"]) == {LANG_OF_FOLDER.get(f, f) for f in FOLDERS.values()}
    assert set(cp.TOOL_LANGS["opengrep"]) <= set(cp.LANG_NAMES)


def test_csharp_line_rule_and_opengrep_on_one_line_are_one_place() -> None:
    """C# has two readers. Where our line rule and the Opengrep rule report the same line, the
    file has one SQL issue with one place, and the place keeps the path Opengrep followed."""
    path = tools.Flow((("source", "Shop/Api.cs", 12), ("sink", "Shop/Data.cs", 40)))
    hits = [
        tools.Hit("opengrep", "sf-cs-sql", "Shop/Data.cs", 40, flow=path),
        tools.Hit("sfrules", "own-cs-sql", "Shop/Data.cs", 40),
        tools.Hit("sfrules", "own-cs-sql", "Shop/Data.cs", 58),
    ]
    (finding,) = cp.to_findings(hits, REPO, SHA)[0]
    assert finding.check_id == "code.pattern.sql" and resolve(finding.check_id).code == "SF-SEC-704"
    assert finding.evidence["lines"] == [40, 58] and finding.evidence["places"] == 2
    assert finding.evidence["tools"] == ["opengrep", "sfrules"]
    assert [f["line"] for f in finding.evidence["flows"]] == [40]


# --- the command line and the output ---------------------------------------------------------


def test_arguments_take_nothing_from_the_repo() -> None:
    args = opengrep_run.opengrep_args()
    assert args[args.index("--config") + 1] == str(RULES)  # our folder, and only one config
    assert args.count("--config") == 1 and "auto" not in args
    assert "--taint-intrafile" in args and "--disable-nosem" in args
    assert "--no-git-ignore" in args
    # Opengrep 2 warns about --disable-version-check (it never asks a server for its version).
    assert "--disable-version-check" not in args and "--experimental" not in args
    ignore = next(a for a in args if a.startswith("--semgrepignore-filename="))
    assert ignore != next(
        a for a in opengrep_run.opengrep_args() if a.startswith("--semgrepignore")
    )
    assert args[args.index("--jobs") + 1] == "1"


def test_data_is_followed_across_files_under_the_same_caps() -> None:
    args = opengrep_run.opengrep_args()
    assert "--enable-interfile" in args  # the flag Opengrep 2.0.0 takes (its CLI source and docs)
    assert args[args.index("--interfile-timeout") + 1] == str(opengrep_run.OPENGREP_CROSS_RULE)
    # Without it 2.0.0 follows nothing across files when handed a file list (seen on the server).
    assert args[args.index("--project-root") + 1] == "."
    assert "--no-git-ignore" in args and any(
        a.startswith("--semgrepignore-filename=") for a in args
    )
    assert args[args.index("--max-memory") + 1] == str(opengrep_run.OPENGREP_MEMORY_MB) == "1024"
    plain = opengrep_run.opengrep_args(cross_file=False)
    assert not any("interfile" in a for a in plain) and "--taint-intrafile" in plain
    assert "--project-root" not in plain
    assert opengrep_run.OPENGREP_CROSS_RUN < opengrep_run.OPENGREP_BUDGET


def test_every_rule_may_follow_data_into_other_files() -> None:
    # The flag alone does nothing: Opengrep 2 follows across files only for a rule that says so.
    for path in _rule_files():
        text = path.read_text(encoding="utf-8")
        assert text.count("\n      taint_interfile: true\n") == 1, path.name
        option = text.index("taint_interfile")
        assert text.index("    options:\n") < option < text.index("    pattern-sources:\n"), path


def test_environment_has_no_scanner_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SEMGREP_RULES", "https://example.com/r.yaml")
    monkeypatch.setenv("SECFLASH_SECRET_KEY", "nope")
    env = opengrep_run._opengrep_env(tmp_path)
    assert "SEMGREP_RULES" not in env and "SECFLASH_SECRET_KEY" not in env
    assert env["HOME"].startswith(str(tmp_path)) and env["PATH"]


def _fake_runs(monkeypatch: pytest.MonkeyPatch, *results: object) -> list[list[str]]:
    """Each run takes the next result: a report dict, an exit code, or an exception to raise."""
    calls: list[list[str]] = []
    todo = list(results)
    monkeypatch.setattr(tools.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake(
        cmd: list[str], cwd: Path, env: object, output: Path, limit: float, memory_mb: int = 0
    ) -> tuple[int, int]:
        calls.append(cmd)
        result = todo.pop(0) if todo else {}
        if isinstance(result, BaseException):
            raise result
        if isinstance(result, int):
            return result, 10
        output.write_text(json.dumps(result), encoding="utf-8")
        return 0, 321

    monkeypatch.setattr(opengrep_run, "_run_capped", fake)
    return calls


def test_recorded_output_keeps_no_source_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded = json.loads((FIX / "output" / "opengrep.json").read_text(encoding="utf-8"))
    assert "hunter2-secret" in json.dumps(recorded)  # the snippet, metavars and trace quote it
    _fake_runs(monkeypatch, recorded)
    res = opengrep_run.run_opengrep(tmp_path, ["app/db.py", "app/big.py"], tmp_path)
    assert res is not None
    assert res.unread == {"app/big.py"} and res.peak_mb == 321  # big.py timed out
    assert res.errors == {"Timeout": 1}
    assert not list(tmp_path.glob("opengrep-*.json"))  # the output doesn't outlive its run
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)
    assert [f.check_id for f in findings] == ["code.pattern.sql"]
    stored = json.dumps([f.model_dump() for f in findings])
    assert "hunter2-secret" not in stored
    assert findings[0].evidence["tools"] == ["opengrep"]
    assert findings[0].evidence["lines"] == [5]


def test_runs_are_chunked_and_one_over_the_cap_loses_only_its_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(opengrep_run, "OPENGREP_CHUNK", 2)
    monkeypatch.setattr(opengrep_run, "OPENGREP_CROSS_FILE", False)
    calls = _fake_runs(monkeypatch, opengrep_run._OverMemory(), {})
    res = opengrep_run.run_opengrep(tmp_path, ["a.py", "b.py", "c.py"], tmp_path)
    assert res is not None and len(calls) == 2
    assert res.unread == {"a.py", "b.py"} and res.stopped == "memory cap"
    assert calls[1][-1] == "c.py" and not res.narrowed
    assert not any("interfile" in a for call in calls for a in call)


_NOT_RUN = {"type": "SemgrepWarning", "message": "2 python targets: rules did not run on them"}


@pytest.mark.parametrize(
    ("first", "why"),
    [
        (opengrep_run._OverMemory(), "memory cap"),
        (tools.subprocess.TimeoutExpired("opengrep", 1), "time cap"),
        # The ways Opengrep 2 says its cross-file search left rules out (read in its source).
        ({"errors": [{"type": "OOM during interfile analysis"}]}, "left out"),
        ({"errors": [{"type": "Out of memory", "rule_id": "sf-py-sql"}]}, "left out"),
        ({"errors": [_NOT_RUN]}, "left out"),
    ],
)
def test_a_cross_file_run_that_cannot_finish_is_done_again_one_file_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: object, why: str
) -> None:
    monkeypatch.setattr(opengrep_run, "OPENGREP_CHUNK", 2)
    hit = {"check_id": "sf-py-sql", "path": "a.py", "start": {"line": 3}}
    calls = _fake_runs(monkeypatch, first, {"results": [hit]}, {})
    res = opengrep_run.run_opengrep(tmp_path, ["a.py", "b.py", "c.py"], tmp_path)
    assert res is not None and len(calls) == 3
    assert "--enable-interfile" in calls[0] and calls[0][-2:] == ["a.py", "b.py"]
    assert "--enable-interfile" not in calls[1] and calls[1][-2:] == ["a.py", "b.py"]
    assert "--enable-interfile" not in calls[2] and calls[2][-1] == "c.py"  # and stays off
    assert res.narrowed == why and not res.stopped and res.unread == set()
    assert [(h.file, h.line) for h in res.hits] == [("a.py", 3)]
    assert not list(tmp_path.glob("opengrep-*.json"))


def test_a_cross_file_run_that_finishes_is_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A file that timed out and a search that stopped at its depth are not reasons to start over.
    report = {
        "results": [{"check_id": "sf-py-sql", "path": "a.py", "start": {"line": 3}}],
        "errors": [
            {"type": "Timeout", "path": "b.py"},
            {"type": "SemgrepWarning", "rule_id": "sf-py-sql", "message": "stopped at depth 3"},
        ],
    }
    calls = _fake_runs(monkeypatch, report)
    res = opengrep_run.run_opengrep(tmp_path, ["a.py", "b.py"], tmp_path)
    assert res is not None and len(calls) == 1 and "--enable-interfile" in calls[0]
    assert not res.narrowed and res.unread == {"b.py"} and len(res.hits) == 1
    assert res.errors == {"Timeout": 1, "SemgrepWarning": 1}


def test_a_plain_run_over_the_cap_still_loses_only_its_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(opengrep_run, "OPENGREP_CHUNK", 2)
    calls = _fake_runs(monkeypatch, opengrep_run._OverMemory(), opengrep_run._OverMemory(), {})
    res = opengrep_run.run_opengrep(tmp_path, ["a.py", "b.py", "c.py"], tmp_path)
    assert res is not None and len(calls) == 3
    assert res.unread == {"a.py", "b.py"} and res.stopped == "memory cap"
    assert res.narrowed == "memory cap" and res.peak_mb == opengrep_run.OPENGREP_MEMORY_MB


def test_time_budget_leaves_the_rest_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(opengrep_run, "OPENGREP_BUDGET", 0)
    calls = _fake_runs(monkeypatch)
    res = opengrep_run.run_opengrep(tmp_path, ["a.py"], tmp_path)
    assert res is not None and not calls
    assert res.unread == {"a.py"} and res.stopped == "time cap"


def test_failed_run_fails_the_tool_and_says_no_more_than_its_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_runs(monkeypatch, 2)
    with pytest.raises(RuntimeError, match=r"^opengrep exited 2$"):
        opengrep_run.run_opengrep(tmp_path, ["a.py"], tmp_path)


def test_memory_cap_stops_a_real_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(opengrep_run, "OPENGREP_MEMORY_MB", 30)
    hog = "import time; x = bytearray(120 * 1024 * 1024); time.sleep(30)"
    with pytest.raises(opengrep_run._OverMemory):
        opengrep_run._run_capped(
            [sys.executable, "-c", hog], tmp_path, dict(os.environ), tmp_path / "o", 60
        )


def test_time_limit_stops_a_real_process(tmp_path: Path) -> None:
    sleeper = "import time; time.sleep(30)"
    with pytest.raises(tools.subprocess.TimeoutExpired):
        opengrep_run._run_capped(
            [sys.executable, "-c", sleeper], tmp_path, dict(os.environ), tmp_path / "o", 0.5
        )


def test_clean_exit_reports_its_peak(tmp_path: Path) -> None:
    keeps = "import time; x = bytearray(60 * 1024 * 1024); time.sleep(1)"
    code, peak = opengrep_run._run_capped(
        [sys.executable, "-c", keeps], tmp_path, dict(os.environ), tmp_path / "o", 30
    )
    assert code == 0 and peak >= 50


# --- the real binary -------------------------------------------------------------------------


@needs_opengrep
def test_each_rule_catches_its_samples_and_nothing_else(tmp_path: Path) -> None:
    res = opengrep_run.run_opengrep(SAMPLES, _sample_files(), tmp_path)
    assert res is not None and not res.stopped
    assert not res.unread, sorted(res.unread)
    got = {(h.rule, h.file, h.line) for h in res.hits}
    assert got == _expected()


@needs_opengrep
def test_a_repo_cannot_silence_a_check(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "app").mkdir(parents=True)
    (root / ".semgrepignore").write_text("*\n", encoding="utf-8")
    (root / ".gitignore").write_text("*.py\n", encoding="utf-8")
    (root / ".semgrep.yml").write_text("rules: []\n", encoding="utf-8")
    (root / ".semgrep").mkdir()
    (root / ".semgrep" / "settings.yml").write_text("has_shown_metrics_notification: true\n")
    (root / "app" / ".semgrepignore").write_text("*\n", encoding="utf-8")
    source = (
        "import os\n"
        "from flask import request\n\n"
        "def a():\n    os.system('a ' + request.args['x'])  # nosem\n\n"
        "def b():\n    os.system('b ' + request.args['x'])  # nosemgrep\n\n"
        "def c():\n    os.system('c ' + request.args['x'])  # noopengrep\n\n"
        "def d():\n    os.system('d ' + request.args['x'])  # nosem: sf-py-shell\n"
    )
    (root / "app" / "run.py").write_text(source, encoding="utf-8")
    res = opengrep_run.run_opengrep(root, ["app/run.py"], tmp_path)
    assert res is not None
    assert sorted(h.line for h in res.hits) == [5, 8, 11, 14]


@needs_opengrep
def test_scan_reports_opengrep_next_to_the_other_tools(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "db.py").write_text(
        "from flask import request\n\n"
        "def f(cur):\n"
        "    password = 'hunter2-secret'\n"
        "    cur.execute(f\"SELECT {password} FROM t WHERE a = '{request.args['q']}'\")\n",
        encoding="utf-8",
    )
    res = cp.scan(root, REPO, SHA, [], [], tmp_path)
    assert res.scanners["opengrep"].startswith("ran on 1 file")
    assert res.stats["opengrep"]["peak_mb"] >= 0 and res.stats["opengrep"]["seconds"] > 0
    sql = next(f for f in res.findings if f.check_id == "code.pattern.sql")
    assert "opengrep" in sql.evidence["tools"]
    assert "hunter2-secret" not in json.dumps(sql.model_dump())
