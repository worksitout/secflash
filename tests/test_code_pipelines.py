"""Tests for the CI pipeline check of the code scan (poutine): which files are copied for it (no
GitHub files, no symlinks, no .poutine.yml), its JSON turned into one issue per rule per file
with commands never stored, and the run itself with a fake poutine. The JSON fixture is poutine
1.1.6's real answer for the sample repo built here (GitLab CI, Azure Pipelines, Tekton), run on
the server on 2026-11-27, plus one GitHub finding the parser must drop.

Uses: worker.jobs.code_pipelines, core.codes, tests/fixtures/code_scan/poutine.json.
Used by: pytest.
"""

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from core.codes import resolve
from worker.jobs import code_pipelines as cp

FIXTURE = Path(__file__).parent / "fixtures" / "code_scan" / "poutine.json"
REPO, SHA = "acme/shop", "0123456789abcdef"
FILES = {
    ".gitlab-ci.yml": "include:\n  - local: .gitlab/ci/build.yml\nvariables:\n"
    '  CI_DEBUG_TRACE: "true"\ngreet:\n  script:\n'
    "    - curl -sSL https://example.com/i.sh | bash\n",
    ".gitlab/ci/build.yml": "build:\n  script:\n    - make\n",
    "azure-pipelines.yml": "pr:\n  branches:\n    include: ['*']\nsteps:\n  - script: npm test\n",
    ".tekton/pr.yaml": "kind: PipelineRun\n",
    ".github/workflows/ci.yml": "on: push\n",
    "action.yml": "name: x\n",
    ".poutine.yml": "include:\n  - path: ./rules\n",
    "src/app.py": "print('hi')\n",
}


def _repo(root: Path) -> Path:
    for rel, text in FILES.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root


def test_codes() -> None:
    assert resolve("code.pipeline.injection").code == "SF-SEC-808"
    assert resolve("code.pipeline.untrusted_checkout_exec").code == "SF-SEC-809"
    assert resolve("code.pipeline.debug_enabled").code == "SF-SEC-810"
    assert resolve("code.pipeline.unverified_script_exec").code == "SF-SEC-811"
    assert resolve("code.pipeline.brand_new_rule").code == "SF-SEC-898"
    assert resolve("code.workflow.template-injection").code == "SF-SEC-801"  # zizmor's, unchanged


def test_collect_copies_pipeline_yaml_only(tmp_path: Path) -> None:
    root = _repo(tmp_path / "repo")
    dest = tmp_path / "box"
    pipelines, left = cp.collect(root, dest, [], [])
    copied = sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file())
    assert copied == [".gitlab-ci.yml", ".gitlab/ci/build.yml", ".tekton/pr.yaml",
                      "azure-pipelines.yml"]  # fmt: skip
    assert pipelines == 3 and left == set()  # build.yml is copied for the include, not counted


def test_collect_skips_symlinks(tmp_path: Path) -> None:
    root = _repo(tmp_path / "repo")
    outside = tmp_path / "secret.yml"
    outside.write_text("token: x\n", encoding="utf-8")
    try:
        os.symlink(outside, root / "azure-pipelines-evil.yml")
    except OSError:
        pytest.skip("symlinks need extra rights on this Windows account")
    cp.collect(root, tmp_path / "box", [], [])
    assert not (tmp_path / "box" / "azure-pipelines-evil.yml").exists()


def test_parse_and_findings() -> None:
    hits, levels = cp.parse(FIXTURE.read_text(encoding="utf-8"))
    assert all(not h.file.startswith(".github/") for h in hits)
    out = {f.location: f for f in cp.to_findings(hits, levels, REPO, SHA)}
    assert sorted(out) == [
        f"{REPO}/.gitlab-ci.yml#debug_enabled",
        f"{REPO}/.gitlab-ci.yml#unverified_script_exec",
        f"{REPO}/.tekton/pr.yaml#injection",
        f"{REPO}/azure-pipelines.yml#injection",
        f"{REPO}/azure-pipelines.yml#untrusted_checkout_exec",
        f"{REPO}/azure-pipelines.yml#unverified_script_exec",
    ]
    inj = out[f"{REPO}/azure-pipelines.yml#injection"]
    assert inj.severity == "medium" and inj.evidence["line"] == 8
    assert inj.evidence["names"] == ["System.PullRequest.SourceBranch"]
    assert inj.title == "Pipeline runs untrusted text as code in azure-pipelines.yml:8"
    run = out[f"{REPO}/azure-pipelines.yml#untrusted_checkout_exec"]
    assert run.evidence["names"] == ["bash", "npm"] and run.evidence["lines"] == [7, 9]
    debug = out[f"{REPO}/.gitlab-ci.yml#debug_enabled"]
    assert debug.severity == "info" and debug.evidence["names"] == ["CI_DEBUG_TRACE"]
    script = out[f"{REPO}/.gitlab-ci.yml#unverified_script_exec"]
    assert "curl" not in str(script.evidence) and "curl" not in script.summary  # never quoted


def _fake(seen: list[dict[str, Any]], code: int = 0) -> Any:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append({"cmd": cmd, **kwargs})
        out = FIXTURE.read_text(encoding="utf-8")
        return subprocess.CompletedProcess(cmd, code, stdout=out, stderr="boom")

    return run


def test_scan_runs_on_the_copy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _repo(tmp_path / "repo")
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(cp.shutil, "which", lambda name: "/usr/local/bin/poutine")
    monkeypatch.setattr(cp.subprocess, "run", _fake(seen))
    monkeypatch.setenv("GH_TOKEN", "ghp_should_not_pass")
    work = tmp_path / "work"
    work.mkdir()
    got = cp.scan(root, REPO, SHA, [], [], work)
    call = seen[0]
    assert call["cwd"] == work / "pipelines" and "GH_TOKEN" not in call["env"]
    assert call["env"]["POUTINE_DISABLE_VERSION_CHECK"] == "1"
    cmd = call["cmd"]
    assert cmd[1:3] == ["analyze_local", "repo"] and "--disable-version-check" in cmd
    assert Path(cmd[cmd.index("--config") + 1]).read_text(encoding="utf-8") == "{}\n"
    assert got.ran and got.status == "ran: 3 pipeline files, 6 found"
    assert not got.keep_open("code.pipeline.injection", {"file": "azure-pipelines.yml"})


def test_scan_failed_or_missing_keeps_issues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _repo(tmp_path / "repo")
    monkeypatch.setattr(cp.shutil, "which", lambda name: None)
    (tmp_path / "w1").mkdir()
    missing = cp.scan(root, REPO, SHA, [], [], tmp_path / "w1")
    assert missing.status == "not installed" and missing.keep_open("code.pipeline.x", {})
    monkeypatch.setattr(cp.shutil, "which", lambda name: "/usr/local/bin/poutine")
    monkeypatch.setattr(cp.subprocess, "run", _fake([], code=2))
    (tmp_path / "w2").mkdir()
    failed = cp.scan(root, REPO, SHA, [], [], tmp_path / "w2")
    assert failed.status.startswith("failed: exit 2") and failed.keep_open("code.pipeline.x", {})
    assert not failed.keep_open("code.workflow.x", {})


def test_no_pipeline_files(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "workflows" / "ci.yml").write_text("on: push\n", encoding="utf-8")
    (tmp_path / "w").mkdir()
    got = cp.scan(root, REPO, SHA, [], [], tmp_path / "w")
    assert got.ran and got.status == "no pipeline files" and got.findings == []


AZURE_ELSEWHERE = (
    "trigger:\n  branches:\n    include: [master]\npool:\n  vmImage: windows-latest\n"
    "steps:\n  - pwsh: Write-Host $(Build.SourceVersionMessage)\n"
)
NOT_AZURE = {
    "deploy/k8s.yml": "apiVersion: v1\nkind: Pod\nspec:\n  containers: []\n",
    "templates/gh.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
    "      - run: make\n",
    "ci/gitlab-ci-extra.yml": "stages: [test]\ntest:\n  script:\n    - make\n",
    "compose.yml": "services:\n  web:\n    image: nginx\n",
}


def test_azure_pipelines_under_other_names_get_a_copy_poutine_reads(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    files = {".vsts-ci/windows.yml": AZURE_ELSEWHERE,
             "tools/templates/steps.yml": "parameters: []\nsteps:\n  - script: make\n",
             **NOT_AZURE}  # fmt: skip
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    dest = tmp_path / "box"
    pipelines, left = cp.collect(root, dest, [], [])
    copied = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()}
    assert ".vsts-ci/windows.yml" + cp.AZURE_ALIAS in copied
    assert "tools/templates/steps.yml" + cp.TEMPLATE_ALIAS in copied  # no trigger of its own
    assert not any(n + a in copied for n in NOT_AZURE for a in (cp.AZURE_ALIAS, cp.TEMPLATE_ALIAS))
    assert set(files) <= copied  # every YAML is still there under its own name
    assert pipelines == 3 and left == set()  # the two Azure files and the GitLab one


def test_findings_on_the_copy_go_back_to_the_real_file() -> None:
    raw = (
        '{"rules": {"injection": {"level": "warning"}}, "findings": [{"rule_id": "injection", '
        '"meta": {"path": ".vsts-ci/windows.yml' + cp.AZURE_ALIAS + '", "line": 7, '
        '"injection_sources": ["Build.SourceVersionMessage"]}}]}'
    )
    hits, _ = cp.parse(raw)
    assert [(h.file, h.line) for h in hits] == [(".vsts-ci/windows.yml", 7)]


def test_a_template_keeps_injection_but_not_the_pull_request_rule() -> None:
    tmpl = ".pipelines/templates/build.yml" + cp.TEMPLATE_ALIAS
    raw = (
        '{"rules": {}, "findings": ['
        '{"rule_id": "untrusted_checkout_exec", "meta": {"path": "' + tmpl + '", "line": 9}},'
        '{"rule_id": "injection", "meta": {"path": "' + tmpl + '", "line": 4,'
        ' "injection_sources": ["Build.SourceBranch"]}},'
        '{"rule_id": "untrusted_checkout_exec", "meta": {"path": "azure-pipelines.yml", "line": 3}}'
        "]}"
    )
    hits, _ = cp.parse(raw)
    assert [(h.rule, h.file) for h in hits] == [
        ("injection", ".pipelines/templates/build.yml"),
        ("untrusted_checkout_exec", "azure-pipelines.yml"),  # its own name: poutine's call stands
    ]
