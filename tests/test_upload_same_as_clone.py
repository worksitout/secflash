"""An uploaded repo zip must find what a clone of the same files finds. The same small tree is
scanned twice: committed to a local git repo and cloned (GitHub's API mocked), and zipped and
uploaded. Whatever scanners are installed run in both; the findings must be the same kinds, in
the same files, at the same severity. Only what names the place differs (the repo's name or
"upload", a commit or none), and the zip has no links to GitHub.

Uses: worker.jobs.code_scan, tests.helpers, tests.upload_helpers, respx, git. Used by: pytest.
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
from app.services.github import API
from tests.helpers import client, setup_admin
from tests.upload_helpers import zip_bytes
from worker.jobs import code_github, code_scan, secret_tool
from worker.main import run_one

REPO = "me/shop"
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
TREE: dict[str, str] = {
    ".mcp.json": json.dumps({"mcpServers": {"docs": {"command": "npx", "args": ["-y", "d"]}}}),
    "config.js": f'const t = "{TOKEN}";\n',
    "Dockerfile": 'FROM node:18\nCOPY . /app\nCMD ["node", "/app/i.js"]\n',
    "src/run.py": (
        "import subprocess\n"
        "from flask import Flask, request\n\n"
        "app = Flask(__name__)\n\n\n"
        '@app.route("/run")\n'
        "def run():\n"
        '    return subprocess.check_output(request.args["cmd"], shell=True)\n'
    ),
    "src/index.js": 'export const hello = () => "hi";\n',
}


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


def _shape(db: Session, app_id: int) -> set[tuple[str, str, str]]:
    rows = db.query(Finding).filter_by(app_id=app_id, status="open")
    return {(f.check_id, code_scan.finding_file(f.evidence), f.severity) for f in rows}


@respx.mock
def test_a_zip_finds_what_a_clone_finds(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    origin = tmp_path / "origin"
    for name, content in TREE.items():
        (origin / name).parent.mkdir(parents=True, exist_ok=True)
        (origin / name).write_text(content, encoding="utf-8", newline="\n")
    _git("init", "-q", "-b", "main", cwd=origin)
    _git("config", "user.email", "dev@example.com", cwd=origin)
    _git("config", "user.name", "Dev", cwd=origin)
    _git("config", "core.autocrlf", "false", cwd=origin)
    _git("add", "-A", cwd=origin)
    _git("commit", "-qm", "first", cwd=origin)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(origin))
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
    cloned = c.post("/api/apps", json={"repo": REPO}).json()
    c.post("/api/scans", json={"app_id": cloned["id"], "kinds": ["code_scan"]})
    while run_one(db):
        pass
    zipped = c.post(
        "/api/uploads",
        params={"kind": "repo_zip", "filename": "shop.zip", "name": "Zipped"},
        content=zip_bytes({f"shop-main/{name}": text for name, text in TREE.items()}),
    ).json()
    while run_one(db):
        pass
    db.expire_all()
    from_clone, from_zip = _shape(db, cloned["id"]), _shape(db, zipped["app_id"])
    assert from_clone == from_zip
    # Tool-free readers always run, so the comparison is never of two empty sets.
    assert ("code.agent.unpinned", ".mcp.json", "medium") in from_zip
    if shutil.which(secret_tool.name()):
        assert ("code.secret.github-pat", "config.js", "critical") in from_zip
    results = {r.app_id: r.data for r in db.query(CheckResult).filter_by(source="code_scan").all()}
    ran_clone = results[cloned["id"]]["scanners"]
    ran_zip = results[zipped["app_id"]]["scanners"]
    # The same scanners ran, with the same outcome line (how many each found).
    assert ran_clone == ran_zip
    assert results[cloned["id"]]["routes"] == results[zipped["app_id"]]["routes"]
    assert results[cloned["id"]]["repo_scan"] == results[zipped["app_id"]]["repo_scan"]
    # Only the zip is without history and without GitHub links.
    assert results[zipped["app_id"]]["upload"]["history"] is False
    zip_evidence = json.dumps(
        [f.evidence for f in db.query(Finding).filter_by(app_id=zipped["app_id"])]
    )
    assert "github.com/upload" not in zip_evidence and TOKEN not in zip_evidence
