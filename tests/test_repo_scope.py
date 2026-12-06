"""Repo scan scope: the gitignore-like path matcher (core.repo_scope), .secflashignore reading,
the API storing the globs with defaults, and a code scan on a local repo dropping findings in
excluded files.

Uses: core.repo_scope, worker.jobs (code_scan, code_github), the API client, git. Used by: `pytest`.
"""

import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import CheckResult, Finding
from core.repo_scope import (
    DEFAULT_REPO_EXCLUDE,
    parse_repo_patterns,
    path_in_scope,
    read_ignore_file,
)
from tests.helpers import client, setup_admin
from worker.jobs import code_github, secret_tool
from worker.main import run_one

API = "https://api.github.com"
REPO = "me/shop"
DEFAULTS = parse_repo_patterns(DEFAULT_REPO_EXCLUDE)


def test_bare_name_matches_at_any_depth() -> None:
    assert not path_in_scope("node_modules/lodash/package.json", [], DEFAULTS)
    assert not path_in_scope("web/node_modules/x/package-lock.json", [], DEFAULTS)
    assert not path_in_scope("api/tests/fixtures/key.py", [], DEFAULTS)
    assert path_in_scope("package-lock.json", [], DEFAULTS)
    assert path_in_scope("src/testing/helpers.py", [], DEFAULTS)  # "test" is not a prefix match


def test_slash_anchors_to_the_root_and_globs() -> None:
    assert not path_in_scope("docs/a.md", [], ["/docs"])
    assert path_in_scope("web/docs/a.md", [], ["/docs"])
    assert not path_in_scope("web/a.min.js", [], ["*.min.js"])
    assert path_in_scope("web/a.js", [], ["*.min.js"])
    assert not path_in_scope("web/src/a/b/c.snap", [], ["web/**/*.snap"])
    assert path_in_scope("api/x.snap", [], ["web/**/*.snap"])
    assert not path_in_scope(".github/workflows/ci.yml", [], [".github"])


def test_include_limits_and_exclude_wins() -> None:
    assert path_in_scope("apps/web/package-lock.json", ["apps/web"], [])
    assert not path_in_scope("apps/api/uv.lock", ["apps/web"], [])
    assert not path_in_scope("apps/web/node_modules/x.json", ["apps/web"], ["node_modules"])
    assert path_in_scope("", ["apps/web"], [])  # findings with no file aren't hidden


def test_negation_lines_are_dropped() -> None:
    assert parse_repo_patterns("dist\n!dist/keep.js\n# note") == ["dist"]


def test_ignore_file_is_read_and_capped(tmp_path: Path) -> None:
    assert read_ignore_file(tmp_path) == []
    (tmp_path / ".secflashignore").write_text("# ours\nlegacy/\n*.snap\n!legacy/keep\n")
    assert read_ignore_file(tmp_path) == ["legacy/", "*.snap"]


def test_ignore_file_symlink_is_not_followed(tmp_path: Path) -> None:
    (tmp_path / "elsewhere").write_text("src\n")
    (tmp_path / ".secflashignore").symlink_to(tmp_path / "elsewhere")
    assert read_ignore_file(tmp_path) == []


def test_repo_scope_defaults_and_cleaning_via_api(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": "https://repo-scope.example"}).json()
    assert app["repo_include"] == ""
    assert app["repo_exclude"] == DEFAULT_REPO_EXCLUDE
    r = c.patch(
        f"/api/apps/{app['id']}",
        json={"repo_include": "apps/web\n\n# x", "repo_exclude": "node_modules\n!keep, dist"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["repo_include"] == "apps/web"
    assert r.json()["repo_exclude"] == "node_modules\ndist"


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


@pytest.fixture
def scoped_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repo with a token in src/, another in tests/, a Dockerfile, and a .secflashignore
    that excludes the Dockerfile."""
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    repo = tmp_path / "origin"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    _git("init", "-q", "-b", "main", cwd=repo)
    _git("config", "user.email", "dev@example.com", cwd=repo)
    _git("config", "user.name", "Dev", cwd=repo)
    tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    (repo / "src" / "config.js").write_text(f'const t = "{tok}";\n')
    (repo / "tests" / "fake.js").write_text(f'const t = "{tok[:-4]}Zz9Y";\n')
    (repo / "Dockerfile").write_text('FROM node:18\nCOPY . /app\nCMD ["node", "/app/i.js"]\n')
    (repo / ".secflashignore").write_text("# not ours to fix\nDockerfile\n")
    _git("add", "-A", cwd=repo)
    _git("commit", "-qm", "first", cwd=repo)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(repo))
    return repo


@respx.mock
def test_code_scan_drops_findings_outside_the_scope(db: Session, scoped_repo: Path) -> None:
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
    app = c.post("/api/apps", json={"url": "https://scoped-repo.example"}).json()
    assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
    c.post("/api/scans", json={"app_id": app["id"], "kinds": ["code_scan"]})
    while run_one(db):
        pass
    result = db.query(CheckResult).filter_by(app_id=app["id"], source="code_scan").one()
    scope = result.data["scope"]
    assert "tests" in scope["exclude"] and "Dockerfile" in scope["exclude"]
    assert scope["from_ignore_file"] == 1
    files = {(f.evidence or {}).get("file") for f in db.query(Finding).filter_by(app_id=app["id"])}
    if shutil.which(secret_tool.name()):
        assert "src/config.js" in files
        assert "tests/fake.js" not in files  # default exclude
    if shutil.which("trivy"):
        assert "Dockerfile" not in files  # excluded by the repo's .secflashignore
    if shutil.which(secret_tool.name()) or shutil.which("trivy"):
        assert scope["hidden"] >= 1
    assert "A1b2C3d4" not in json.dumps(result.data)
