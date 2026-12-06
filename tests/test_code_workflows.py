"""Tests for the GitHub workflow audit (zizmor) in the code scan: reading real zizmor 1.31.1 output
(tests/fixtures/code_scan/zizmor.json, from a sample workflow), the command's safety flags, what
stays open when it can't run, and a real zizmor run where the binary is installed.
Uses: worker.jobs.code_workflows, core.codes. Used by: pytest.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from core.codes import CODES, resolve
from core.codes.repo_workflows import REPO_WORKFLOWS
from core.findings import Severity
from worker.jobs import code_workflows as cw

FIX = Path(__file__).parent / "fixtures" / "code_scan" / "zizmor.json"
BAD = Path(__file__).parent / "fixtures" / "code_scan" / "bad-workflow.yml"
REPO = "me/shop"
SHA = "a" * 40


def _hits() -> list[cw.Hit]:
    return cw.parse(FIX.read_text(encoding="utf-8"))


def test_parse_keeps_primary_locations_with_one_based_lines() -> None:
    hits = _hits()
    assert {h.file for h in hits} == {".github/workflows/bad.yml"}
    injection = next(h for h in hits if h.audit == "template-injection")
    assert injection.line == 12 and injection.severity == "high"


def test_one_issue_per_audit_per_file_and_no_quoted_lines() -> None:
    out = cw.to_findings(_hits(), REPO, SHA)
    ids = [f.check_id for f in out]
    assert len(ids) == len(set(ids))
    assert "code.workflow.template-injection" in ids
    pinned = next(f for f in out if f.check_id == "code.workflow.unpinned-uses")
    assert pinned.location == "me/shop/.github/workflows/bad.yml#unpinned-uses"
    assert pinned.evidence["lines"] == [9, 13, 26]
    assert pinned.evidence["commit"] == SHA[:12]
    assert pinned.evidence["link"].endswith("/.github/workflows/bad.yml#L9")
    assert "(3 places)" in pinned.title and "Pin each action" in pinned.fix
    # The sample has a hard-coded password: zizmor quotes that line, we must not keep it.
    assert "hunter2" not in json.dumps([f.model_dump(mode="json") for f in out])


def test_low_confidence_is_dropped_and_nothing_is_critical() -> None:
    out = cw.to_findings(_hits(), REPO, SHA)
    assert "code.workflow.artipacked" not in {f.check_id for f in out}  # Low confidence here
    assert {f.severity for f in out} == {Severity.medium}
    low = cw.Hit("github-env", "x", ".github/workflows/a.yml", 3, "low", "high")
    assert cw.to_findings([low], REPO, SHA)[0].severity == Severity.info


def test_a_result_with_an_ignore_comment_is_still_read() -> None:
    # The sample's first unpinned line carries `# zizmor: ignore[unpinned-uses]`. zizmor runs
    # with --no-ignores, so we still get it, flagged; judge() leaves it out and counts it
    # (tests/test_fp_workflow_judge.py).
    marked = [h for h in _hits() if h.audit == "unpinned-uses" and h.line == 9]
    assert marked and marked[0].ignored
    raw = json.loads(FIX.read_text(encoding="utf-8"))
    assert any(i.get("ignored") for i in raw)


def test_every_audit_of_the_sample_has_its_own_code_and_unknown_ones_a_catch_all() -> None:
    for hit in _hits():
        code = resolve(cw.PREFIX + hit.audit, "code")
        assert code.code.startswith("SF-SEC-8"), hit.audit
    assert resolve(cw.PREFIX + "a-new-audit", "code").code == "SF-SEC-899"
    assert resolve(cw.PREFIX + "none", "code").code == "SF-SEC-899"


def test_codes_sit_in_their_subgroup() -> None:
    from core.codes import GROUPS

    security = next(g for g in GROUPS if g.code == "SEC")
    assert security.subgroup(800).name == "CI pipelines"
    assert all(c.subgroup == 800 and c.sources == ("code_scan",) for c in REPO_WORKFLOWS)
    assert {c.code for c in CODES if c.subgroup == 800} >= {"SF-SEC-801", "SF-SEC-899"}


def test_command_is_offline_with_no_repo_config(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cw.shutil, "which", lambda name: f"/usr/bin/{name}")
    cmd = cw.command("/usr/bin/zizmor", Path("/tmp/c"))
    assert cmd[:3] == ["/usr/bin/prlimit", f"--as={cw.MEMORY_CAP}", "--"]
    for flag in ("--offline", "--no-config", "--no-ignores", "--format=json-v1"):
        assert flag in cmd
    assert "--collect=workflows" in cmd and cmd[-1] == "."
    assert not any(c.startswith(("--gh-token", "--config", "--fix")) for c in cmd)


def test_memory_cap_needs_prlimit_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cw.shutil, "which", lambda name: None)
    assert cw.command("zizmor", Path("/tmp/c"))[0] == "zizmor"


def test_environment_carries_no_token(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for name in ("GH_TOKEN", "GITHUB_TOKEN", "ZIZMOR_GITHUB_TOKEN"):
        monkeypatch.setenv(name, "ghp_secret")
    env = cw._env(tmp_path)
    assert env["ZIZMOR_OFFLINE"] == "1" and not {k for k in env if "TOKEN" in k}


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "repo"
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True)
    for name, text in files.items():
        (wf / name).write_text(text, encoding="utf-8")
    return root


def test_collect_copies_only_top_level_regular_workflows(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"ci.yml": "x", "b.yaml": "y", "notes.txt": "z"})
    (root / ".github" / "workflows" / "deep").mkdir()
    (root / ".github" / "workflows" / "deep" / "x.yml").write_text("z", encoding="utf-8")
    (root / ".github" / "zizmor.yml").write_text("rules: {}", encoding="utf-8")
    (root / ".github" / "workflows" / "big.yml").write_bytes(b"x" * (cw.MAX_FILE_BYTES + 1))
    dest = tmp_path / "box"
    dest.mkdir()
    copied, unread = cw.collect(root, dest)
    assert copied == 2 and unread == {".github/workflows/big.yml"}
    names = sorted(p.name for p in (dest / ".github" / "workflows").iterdir())
    assert names == ["b.yaml", "ci.yml"]
    assert not (dest / ".github" / "zizmor.yml").exists()


def test_collect_refuses_symlinks(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"ci.yml": "x"})
    outside = tmp_path / "secret.yml"
    outside.write_text("password", encoding="utf-8")
    try:
        os.symlink(outside, root / ".github" / "workflows" / "link.yml")
    except OSError:
        pytest.skip("this machine can't make symlinks")
    dest = tmp_path / "box"
    dest.mkdir()
    copied, unread = cw.collect(root, dest)
    assert copied == 1 and unread == {".github/workflows/link.yml"}


def _fake_run(stdout: str = "[]", stderr: str = "", code: int = 0) -> Any:
    def run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, code, stdout, stderr)

    return run


def _scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Any, files: dict[str, str] | None = None
) -> cw.WorkflowScan:
    monkeypatch.setattr(cw.shutil, "which", lambda name: f"/x/{name}" if name == cw.TOOL else None)
    monkeypatch.setattr(cw.subprocess, "run", run)
    root = _repo(tmp_path, files if files is not None else {"ci.yml": "on: push"})
    work = tmp_path / "work"
    work.mkdir()
    return cw.scan(root, REPO, SHA, work)


def test_scan_reports_and_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = _scan(tmp_path, monkeypatch, _fake_run(FIX.read_text(encoding="utf-8")))
    assert out.ran and "ran: 1 files" in out.status and out.findings
    assert not out.keep_open("code.workflow.template-injection", {"file": "x"})


def test_a_clean_run_passes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (f,) = _scan(tmp_path, monkeypatch, _fake_run()).findings
    assert f.severity == Severity.ok and f.check_id == "code.workflow.none"


def test_no_workflows_at_all_closes_old_issues_but_passes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = _scan(tmp_path, monkeypatch, lambda *a, **k: pytest.fail("nothing to run"), {})
    assert out.status == "no workflow files" and out.ran and out.findings == []
    assert not out.keep_open("code.workflow.x", {"file": "gone"})


@pytest.mark.parametrize(
    ("run", "words"),
    [
        (_fake_run(code=1, stderr="boom"), "failed: exit 1"),
        (_fake_run(stdout="{oops"), "unreadable output"),
        (_fake_run(code=1, stderr="error: no inputs collected"), "no workflow it could read"),
    ],
)
def test_a_failed_run_keeps_old_issues_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Any, words: str
) -> None:
    out = _scan(tmp_path, monkeypatch, run)
    assert words in out.status and out.findings == []
    assert out.keep_open("code.workflow.x", {"file": "any"})
    assert not out.keep_open("code.secret.x", {"file": "any"})


def test_a_timeout_keeps_old_issues_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(cmd: list[str], **kw: Any) -> None:
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    out = _scan(tmp_path, monkeypatch, slow)
    assert "failed: over 120 seconds" in out.status
    assert out.keep_open("code.workflow.x", {})


def test_a_partly_read_run_closes_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _fake_run(stderr="WARN failed to parse input: bad yaml")
    out = _scan(tmp_path, monkeypatch, run)
    assert out.ran and out.partial and out.findings == [] and "some unreadable" in out.status
    assert out.keep_open("code.workflow.x", {"file": "any"})


def test_without_zizmor_it_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cw.shutil, "which", lambda name: None)
    root = _repo(tmp_path, {"ci.yml": "on: push"})
    work = tmp_path / "work"
    work.mkdir()
    out = cw.scan(root, REPO, SHA, work)
    assert out.status == "not installed" and out.keep_open("code.workflow.x", {})


@pytest.mark.skipif(shutil.which("zizmor") is None, reason="zizmor not installed")
def test_real_zizmor_run(tmp_path: Path) -> None:
    root = _repo(tmp_path, {"bad.yml": BAD.read_text(encoding="utf-8"), "zizmor.yml": ""})
    (root / ".github" / "zizmor.yml").write_text(
        "rules:\n  template-injection:\n    disable: true\n", encoding="utf-8"
    )
    work = tmp_path / "work"
    work.mkdir()
    out = cw.scan(root, REPO, SHA, work)
    ids = {f.check_id for f in out.findings}
    assert out.ran and "code.workflow.template-injection" in ids  # the repo's config is ignored
    assert "code.workflow.unpinned-uses" in ids
    pinned = next(f for f in out.findings if f.check_id == "code.workflow.unpinned-uses")
    assert 9 in pinned.evidence["lines"]  # so is its ignore comment
    assert "hunter2" not in json.dumps([f.model_dump(mode="json") for f in out.findings])
