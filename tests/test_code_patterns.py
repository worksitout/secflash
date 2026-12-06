"""Tests for the code pattern scan (risky patterns in the repo's own source): reading real Bandit,
ESLint and gosec output recorded from the fixture repos in tests/fixtures/code_patterns (offline),
the categories, severities, caps and "stays open" rules, file picking with the repo scope, and,
where the tools are installed (CI, the worker image), real runs on the fixture repos, including
that the repo's own .bandit and eslint.config.js are never used.

Uses: worker.jobs.code_patterns, tests/fixtures/code_patterns. Used by: pytest.
"""

import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, CheckResult, Finding
from app.services.github import API
from core.codes import resolve
from core.repo_scope import DEFAULT_REPO_EXCLUDE, parse_repo_patterns
from tests.helpers import client, setup_admin
from worker.jobs import code_github, code_scan
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import opengrep_run, tools
from worker.jobs.code_patterns.tools import Hit
from worker.main import run_one

FIX = Path(__file__).parent / "fixtures" / "code_patterns"
OUT = FIX / "output"
REPO, SHA = "me/shop", "abc123def4567890"
EXCLUDE = parse_repo_patterns(DEFAULT_REPO_EXCLUDE)


def _copy(lang: str, tmp_path: Path) -> Path:
    dest = tmp_path / lang
    shutil.copytree(FIX / lang, dest)
    return dest


def _fake_tool(monkeypatch: pytest.MonkeyPatch, output: str) -> list[list[str]]:
    """Every tool 'installed', and every run returns the recorded output."""
    calls: list[list[str]] = []
    monkeypatch.setattr(tools.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(tools, "eslint_runner", lambda: Path("/opt/run-eslint.mjs"))

    def fake_exec(cmd: list[str], cwd: Path, env: object = None, ok: object = None) -> str:
        calls.append(cmd)
        return output

    monkeypatch.setattr(tools, "_exec", fake_exec)
    return calls


def _by_cat(findings: list) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.check_id.removeprefix(cp.PREFIX), []).append(f)
    return out


# --- recorded output ------------------------------------------------------------------------


def test_bandit_output_to_findings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _copy("python", tmp_path)
    calls = _fake_tool(monkeypatch, (OUT / "bandit.json").read_text())
    res = tools.run_bandit(root, ["app/db.py"], sorted(cp.TOOLS["bandit"]))
    assert res is not None and not res.unread
    cmd = calls[0]
    assert cmd[cmd.index("--ini") + 1] == str(tools.BANDIT_INI)  # never the repo's .bandit
    assert "B311" not in cmd[cmd.index("-t") + 1]  # noisy tests aren't even run
    findings, counts, capped = cp.to_findings(res.hits, REPO, SHA)
    cats = _by_cat(findings)
    assert set(cats) == {"sql", "exec", "shell", "crypto", "tls", "password", "xss", "other"}
    (sql,) = cats["sql"]  # B608 twice in one file: one finding, both lines
    assert sql.location == "me/shop/app/db.py" and sql.severity == "medium"
    assert sql.title == "SQL built from strings in app/db.py:7 (2 places)"
    assert sql.evidence["lines"] == [7, 11] and sql.evidence["rules"] == ["B608"]
    assert sql.evidence["link"] == f"https://github.com/{REPO}/blob/{SHA}/app/db.py#L7"
    assert resolve(sql.check_id).code == "SF-SEC-704"
    (exec_,) = cats["exec"]  # eval, yaml.load and pickle in run.py; the # nosec line is skipped
    assert exec_.evidence["rules"] == ["B301", "B307", "B506"]
    (pw,) = cats["password"]
    assert pw.severity == "info"  # Bandit says LOW: info, never more
    stored = json.dumps([f.model_dump() for f in findings])
    assert "correct-horse" not in stored  # no code, no tool message with the value
    assert counts["sql"] == {"found": 1, "shown": 1, "title": "SQL built from strings"}
    assert not capped


def test_eslint_output_to_findings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _copy("js", tmp_path)
    recorded = json.loads((OUT / "eslint.json").read_text())
    _fake_tool(monkeypatch, json.dumps(recorded))
    res = tools.run_eslint(root, ["src/db.ts"], tmp_path)
    assert res is not None
    assert res.unread == {"src/broken.js"}  # a parse error: not a finding, kept open
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)
    cats = _by_cat(findings)
    (sql,) = cats["sql"]
    assert sql.evidence["file"] == "src/db.ts" and sql.evidence["lines"] == [8, 14]
    assert sql.severity == "medium"  # one of the two goes straight into db.query()
    assert {f.evidence["file"] for f in cats["shell"]} == {"src/run.js"}
    assert cats["shell"][0].evidence["rules"] == [
        "security/detect-child-process",
        "sf/shell-command",
    ]
    assert cats["exec"][0].evidence["lines"] == [12, 13]  # new Function and eval
    assert cats["tls"][0].evidence["lines"] == [6, 9]
    crypto = cats["crypto"][0]
    assert crypto.severity == "medium" and crypto.evidence["rules"] == [
        "sf/weak-cipher",
        "sf/weak-hash",
    ]
    assert cats["xss"][0].severity == "info" and cats["xss"][0].evidence["lines"] == [5, 7]
    assert cats["other"][0].severity == "info"  # unsafe regex


def test_gosec_output_to_findings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _copy("go", tmp_path)
    recorded = (OUT / "gosec.json").read_text().replace("@ROOT@", json.dumps(str(root))[1:-1])
    calls = _fake_tool(monkeypatch, recorded)
    res = tools.run_gosec(root, ["cmd/main.go"], sorted(cp.TOOLS["gosec"]), tmp_path)
    assert res is not None and not res.unread
    assert calls[0][-1] == "./cmd" and "G104" not in calls[0][-2]
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)
    cats = _by_cat(findings)
    # G202 and the taint rule G701 on the same lines: one SQL finding for the file.
    (sql,) = cats["sql"]
    assert sql.evidence["rules"] == ["G202", "G701"] and sql.evidence["lines"] == [20, 21]
    assert sql.location == "me/shop/cmd/main.go"
    assert cats["shell"][0].evidence["rules"] == ["G204", "G702"]
    assert cats["tls"][0].severity == "medium"
    assert cats["crypto"][0].severity == "info"  # MD5: often only a checksum
    assert "xss" not in cats  # gosec's G203 is LOW confidence here: dropped


def test_gosec_taint_rules_are_asked_for_and_filed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """gosec's rules that follow request data across functions (G701 to G710). The output is a
    hand-written stand-in in gosec's JSON shape, not a recording: gosec is not installed here."""
    root = _copy("go", tmp_path)
    recorded = (OUT / "gosec_taint.json").read_text().replace("@ROOT@", root.as_posix())
    calls = _fake_tool(monkeypatch, recorded)
    res = tools.run_gosec(root, ["cmd/main.go"], sorted(cp.TOOLS["gosec"]), tmp_path)
    assert res is not None
    # -include names every rule we keep; gosec runs nothing else. G706 (log lines) is left out.
    asked = calls[0][-2].removeprefix("-include=").split(",")
    kept = ["G701", "G702", "G703", "G704", "G705", "G707", "G708", "G709", "G710"]
    assert [r for r in asked if r.startswith("G7")] == kept
    findings, _, _ = cp.to_findings(res.hits, REPO, SHA)
    codes = {
        rule: (resolve(f.check_id).code, f.severity, f.evidence["lines"])
        for f in findings
        for rule in f.evidence["rules"]
    }
    assert codes == {
        "G701": ("SF-SEC-704", "medium", [86]),  # SQL
        "G703": ("SF-SEC-717", "medium", [22]),  # file path
        "G704": ("SF-SEC-716", "medium", [31]),  # outgoing address
        "G705": ("SF-SEC-710", "medium", [40]),  # HTML
        "G707": ("SF-SEC-711", "medium", [52]),  # email header: no code of its own
        "G708": ("SF-SEC-735", "medium", [61]),  # template
        "G709": ("SF-SEC-705", "medium", [70]),  # unsafe loading
        "G710": ("SF-SEC-742", "medium", [78]),  # redirect
    }  # G702 came back with low confidence: dropped. G706 is not ours: dropped.
    assert all(f.evidence["file"] == "web/handlers.go" for f in findings)
    assert all("stand-in" not in f.summary for f in findings)  # gosec's own text is never kept


def test_gosec_module_it_could_not_read_stays_unread(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root = _copy("go", tmp_path)
    (root / "other").mkdir()
    (root / "other" / "x.go").write_text("package other\n")  # in no module
    _fake_tool(monkeypatch, json.dumps({"Golang errors": {"x": []}, "Issues": [], "Stats": {}}))
    res = tools.run_gosec(root, ["cmd/main.go", "other/x.go"], ["G101"], tmp_path)
    assert res is not None and res.unread == {"cmd/main.go", "other/x.go"}


# --- rules, caps, staying open --------------------------------------------------------------


def test_levels_are_conservative() -> None:
    sql = cp.TOOLS["bandit"]["B608"]
    assert cp.level(sql, Hit("bandit", "B608", "a.py", 1, "MEDIUM", "LOW")) is None
    assert cp.level(sql, Hit("bandit", "B608", "a.py", 1, "LOW", "HIGH")) == "info"
    assert cp.level(sql, Hit("bandit", "B608", "a.py", 1, "HIGH", "HIGH")) == "medium"
    hits = [Hit("bandit", "B999", "a.py", 1, "HIGH", "HIGH")]  # not in our list: dropped
    assert cp.to_findings(hits, REPO, SHA)[0] == []


def test_category_cap_keeps_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cp, "CATEGORY_CAP", 3)
    hits = [Hit("eslint", "sf/tls-off", f"src/f{i}.js", 1) for i in range(5)]
    hits.append(Hit("eslint", "sf/weak-hash", "src/a.js", 2))
    findings, counts, capped = cp.to_findings(hits, REPO, SHA)
    tls = [f for f in findings if f.check_id == "code.pattern.tls"]
    assert len(tls) == 3 and tls[0].evidence["category_total"] == 5
    assert counts["tls"] == {"found": 5, "shown": 3, "title": "Certificate checks turned off"}
    assert capped == {
        ("tls", "src/f3.js"),
        ("tls", "src/f4.js"),
    }
    scan = cp.PatternScan(capped=capped)
    assert scan.keep_open("code.pattern.tls", {"tool": "eslint", "file": "src/f4.js"})
    assert not scan.keep_open("code.pattern.crypto", {"tool": "eslint", "file": "src/a.js"})
    # A file the scan no longer flags closes, even in a category that is over the cap.
    assert not scan.keep_open("code.pattern.tls", {"tool": "eslint", "file": "src/gone.js"})


def test_keep_open_when_tool_or_file_was_not_read() -> None:
    scan = cp.PatternScan(not_run={"bandit"}, unread={"src/broken.js"})
    assert scan.keep_open("code.pattern.sql", {"tool": "bandit", "file": "app/db.py"})
    assert scan.keep_open("code.pattern.xss", {"tool": "eslint", "file": "src/broken.js"})
    assert not scan.keep_open("code.pattern.xss", {"tool": "eslint", "file": "src/view.jsx"})
    assert not scan.keep_open("code.secret.github-pat", {"tool": "bandit"})  # not ours


def test_two_tools_on_one_line_are_one_place() -> None:
    hits = [
        Hit("bandit", "B608", "app/db.py", 7, "MEDIUM", "MEDIUM"),
        Hit("opengrep", "sf-py-sql", "app/db.py", 7),
        Hit("opengrep", "sf-py-sql", "app/db.py", 12),
    ]
    findings, counts, _ = cp.to_findings(hits, REPO, SHA)
    assert counts["sql"] == {"found": 1, "shown": 1, "title": "SQL built from strings"}
    (sql,) = findings
    assert sql.evidence["tools"] == ["bandit", "opengrep"]
    assert sql.evidence["tool"] == "bandit"
    assert sql.evidence["rules"] == ["B608", "sf-py-sql"]
    assert sql.evidence["lines"] == [7, 12] and sql.evidence["places"] == 2
    assert sql.title == "SQL built from strings in app/db.py:7 (2 places)"
    assert "Found by Bandit and Opengrep (B608, sf-py-sql) on lines 7, 12." in sql.summary
    # What each tool says about the line is kept, in the order of the lines.
    assert "SQL text built with string formatting" in sql.summary
    assert "Request data followed into SQL text" in sql.summary


def test_an_issue_two_tools_found_stays_open_when_either_did_not_run() -> None:
    ev = {"tool": "bandit", "tools": ["bandit", "opengrep"], "file": "app/db.py"}
    assert cp.PatternScan(not_run={"opengrep"}).keep_open("code.pattern.sql", ev)
    assert cp.PatternScan(not_run={"bandit"}).keep_open("code.pattern.sql", ev)
    assert not cp.PatternScan(not_run={"eslint"}).keep_open("code.pattern.sql", ev)


def test_collect_respects_scope_and_skips_generated(tmp_path: Path) -> None:
    root = _copy("js", tmp_path)
    (root / "node_modules" / "bad").mkdir(parents=True)
    (root / "node_modules" / "bad" / "index.js").write_text("module.exports = (c) => eval(c)\n")
    (root / "src" / "bundle.min.js").write_text("eval(x)\n")
    (root / "src" / "packed.js").write_text("var a=1;" * 1000)  # minified: no line breaks
    (root / "src" / "types.d.ts").write_text("export type A = string\n")
    (root / "docs").mkdir()
    (root / "docs" / "x.js").write_text("eval(x)\n")
    got = tools.collect(root, [], EXCLUDE)
    # node_modules (default exclude), .min.js and .d.ts are left out; the repo's config is
    # source like any other (linted, never run).
    assert got.files["js"] == [
        "eslint.config.js",
        "docs/x.js",
        "src/broken.js",
        "src/db.ts",
        "src/net.mjs",
        "src/run.js",
        "src/view.jsx",
        "src/pages/[id].tsx",
    ]
    assert got.skipped == {"src/packed.js"}
    only_src = tools.collect(root, ["src"], [*EXCLUDE, "docs"])
    assert (
        "docs/x.js" not in only_src.files["js"] and "eslint.config.js" not in only_src.files["js"]
    )
    py = tools.collect(_copy("python", tmp_path), [], EXCLUDE)
    assert py.files["python"] == ["app/db.py", "app/net.py", "app/run.py", "app/web.py"]


def test_collect_cap_marks_the_rest_unread(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(tools, "MAX_FILES", 2)
    got = tools.collect(_copy("python", tmp_path), [], EXCLUDE)
    assert len(got.files["python"]) == 2 and len(got.skipped) == 2


def test_symlinks_are_not_followed(tmp_path: Path) -> None:
    root = _copy("python", tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("eval(x)\n")
    try:
        (root / "linked").symlink_to(outside, target_is_directory=True)
        (root / "one.py").symlink_to(outside / "secret.py")
    except OSError:
        pytest.skip("symlinks not allowed here")
    got = tools.collect(root, [], EXCLUDE)
    assert not any("linked" in f or f == "one.py" for f in got.files["python"])


def test_missing_tools_are_reported(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _copy("python", tmp_path)
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    res = cp.scan(root, REPO, SHA, [], EXCLUDE, tmp_path)
    assert res.scanners == {
        "bandit": "not installed",
        "eslint": "no JavaScript/TypeScript or Vue/Svelte files",
        "gosec": "no Go files",
        "opengrep": "not installed",
        # Our own rules need no program: they still see the parameter pasted into SQL text.
        "sfrules": "ran on 4 files: 1 found",
    }
    assert res.not_run == {"bandit", "opengrep"}
    (found,) = res.findings
    assert found.check_id == "code.pattern.sql" and found.evidence["file"] == "app/db.py"
    assert found.evidence["lines"] == [7] and found.evidence["tools"] == ["sfrules"]


def test_failed_tool_proves_nothing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    root = _copy("python", tmp_path)
    monkeypatch.setattr(tools.shutil, "which", lambda name: f"/usr/bin/{name}")

    def boom(*args: object, **kwargs: object) -> str:
        raise RuntimeError("bandit exited 2: bad things")

    monkeypatch.setattr(tools, "_exec", boom)
    monkeypatch.setattr(opengrep_run, "run_opengrep", lambda *a: tools.RunOut())
    monkeypatch.setattr(cp, "run_opengrep", lambda *a: tools.RunOut())
    res = cp.scan(root, REPO, SHA, [], EXCLUDE, tmp_path)
    assert res.scanners["bandit"].startswith("failed") and res.not_run == {"bandit"}


# --- the whole code scan job ----------------------------------------------------------------


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


def _old(db: Session, app_id: int, check_id: str, file: str, tool: str) -> Finding:
    app = db.get(App, app_id)
    assert app is not None
    f = Finding(
        app_id=app_id,
        fingerprint=f"old-{tool}",
        source="code_scan",
        check_id=check_id,
        category="code",
        severity="medium",
        title="old",
        location=f"{REPO}/{file}",
        evidence={"tool": tool, "file": file},
        first_seen=app.created_at,
        last_seen=app.created_at,
        status="open",
    )
    db.add(f)
    db.commit()
    return f


@respx.mock
def test_code_scan_job_runs_the_pattern_scan(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    origin = _copy("python", tmp_path)
    (origin / ".secflashignore").write_text("app/web.py\n")
    _git("init", "-q", "-b", "main", cwd=origin)
    _git("config", "user.email", "dev@example.com", cwd=origin)
    _git("config", "user.name", "Dev", cwd=origin)
    _git("add", "-A", cwd=origin)
    _git("commit", "-qm", "first", cwd=origin)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(origin))
    monkeypatch.setattr(code_scan, "run_tool", lambda cmd, ok_codes=(0, 1): None)  # the other three
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    respx.get(f"{API}/repos/{REPO}").mock(
        return_value=httpx.Response(
            200, json={"full_name": REPO, "default_branch": "main", "size": 10}
        )
    )
    respx.get(f"{API}/repos/{REPO}/branches/main").mock(
        return_value=httpx.Response(200, json={"name": "main"})
    )
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    assert c.patch(f"/api/apps/{app_id}", json={"repo": REPO}).status_code == 200
    gone = _old(db, app_id, "code.pattern.xss", "src/old.js", "eslint")  # no JS files now
    kept = _old(db, app_id, "code.pattern.sql", "app/old.py", "bandit")
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["code_scan"]})
    while run_one(db):
        pass
    result = db.query(CheckResult).filter_by(app_id=app_id, source="code_scan").one()
    assert result.data["scanners"]["eslint"] == "no JavaScript/TypeScript or Vue/Svelte files"
    assert result.data["patterns"]["files"]["python"] == 3  # web.py is in .secflashignore
    db.expire_all()
    assert db.get(Finding, gone.id).status == "fixed"  # type: ignore[union-attr]
    found = db.query(Finding).filter_by(app_id=app_id, status="open").all()
    if shutil.which("bandit"):
        assert result.data["scanners"]["bandit"].startswith("ran on 3 files")
        sql = next(f for f in found if f.location == f"{REPO}/app/db.py")
        assert sql.check_id == "code.pattern.sql"
        assert not any(f.location.endswith("web.py") for f in found)
        assert db.get(Finding, kept.id).status == "fixed"  # type: ignore[union-attr]
    else:
        assert result.data["scanners"]["bandit"] == "not installed"
        assert db.get(Finding, kept.id).status == "open"  # a tool that didn't run proves nothing


# --- real tools, where installed ------------------------------------------------------------


@pytest.mark.skipif(shutil.which("bandit") is None, reason="bandit not installed")
def test_real_bandit_ignores_the_repo_settings(tmp_path: Path) -> None:
    root = _copy("python", tmp_path)
    assert (root / ".bandit").is_file()  # it would skip every check if Bandit read it
    res = cp.scan(root, REPO, SHA, [], EXCLUDE, tmp_path)
    assert res.scanners["bandit"].startswith("ran on 4 files")
    cats = _by_cat(res.findings)
    assert {"sql", "exec", "shell", "crypto", "tls", "xss", "other"} <= set(cats)
    assert not any("tests/" in f.evidence["file"] for f in res.findings)


@pytest.mark.skipif(
    shutil.which("node") is None or tools.eslint_runner() is None,
    reason="node or the ESLint runner (npm ci in infra/code-patterns/eslint) not installed",
)
def test_real_eslint_never_loads_the_repo_config(tmp_path: Path) -> None:
    root = _copy("js", tmp_path)
    (root / "node_modules" / "bad").mkdir(parents=True)
    (root / "node_modules" / "bad" / "index.js").write_text("module.exports = (c) => eval(c)\n")
    res = cp.scan(root, REPO, SHA, [], EXCLUDE, tmp_path)
    # eslint.config.js throws when loaded, so a run that loaded it would have failed.
    assert res.scanners["eslint"].startswith("ran on 7 files, 1 not readable"), res.scanners
    cats = _by_cat(res.findings)
    assert {"sql", "exec", "shell", "crypto", "tls", "xss", "other"} <= set(cats)
    # pages/[id].tsx is read as a path, not as a glob.
    assert {f.evidence["file"] for f in cats["xss"]} == {"src/view.jsx", "src/pages/[id].tsx"}
    # The /* eslint-disable */ comment in db.ts is ignored.
    assert any(f.evidence["file"] == "src/db.ts" for f in cats["sql"])
    assert not any(f.evidence["file"].startswith("node_modules") for f in res.findings)


@pytest.mark.skipif(
    shutil.which("gosec") is None or shutil.which("go") is None, reason="gosec or go missing"
)
def test_real_gosec_offline(tmp_path: Path) -> None:
    root = _copy("go", tmp_path)
    res = cp.scan(root, REPO, SHA, [], EXCLUDE, tmp_path)
    assert res.scanners["gosec"].startswith("ran on 1 file:"), res.scanners
    assert {"sql", "shell", "crypto", "tls"} <= set(_by_cat(res.findings))
