"""Fakes for the pull request review tests: a local git repo with a base branch and a pull request
head (refs/pull/7/head), the scanners answering from fixed output, and just enough of GitHub's
API (repo, commit statuses, the summary comment, a review with line comments) on respx.

Uses: git, respx, worker.jobs (code_scan, code_patterns). Used by: tests/test_change_review*.py.
"""

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy.orm import Session

from app.models import App, ChangeReview
from app.services.change_reviews import KIND
from app.services.github import API
from app.services.projects import default_project
from app.services.settings import set_setting
from worker.jobs import code_patterns, code_scan, secret_tool
from worker.jobs.code_patterns.tools import Hit, RunOut
from worker.queue import enqueue

REPO = "me/shop"
BASE = f"{API}/repos/{REPO}"
NUMBER = 7
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FIX = Path(__file__).parent / "fixtures" / "code_scan"


def git(*args: str, cwd: Path) -> str:
    done = subprocess.run(  # noqa: S603
        ["git", *args],  # noqa: S607
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def _commit(repo: Path, message: str) -> str:
    git("add", "-A", cwd=repo)
    git("commit", "-qm", message, cwd=repo)
    return git("rev-parse", "HEAD", cwd=repo)


def make_repo(tmp_path: Path) -> tuple[Path, str]:
    """(the origin repo, the pull request's head commit). main has an old eval on line 2 of
    app/run.py; the pull request adds an eval on line 5 and a config.py with a token on line 2."""
    repo = tmp_path / "origin"
    (repo / "app").mkdir(parents=True)
    git("init", "-q", "-b", "main", cwd=repo)
    git("config", "user.email", "dev@example.com", cwd=repo)
    git("config", "user.name", "Dev", cwd=repo)
    (repo / "app" / "run.py").write_text("def old(x):\n    return eval(x)\n\n")
    (repo / "package-lock.json").write_text("{}\n")
    _commit(repo, "first")
    git("checkout", "-q", "-b", "feature", cwd=repo)
    with (repo / "app" / "run.py").open("a") as fh:
        fh.write("def new(y):\n    return eval(y)\n")
    (repo / "config.py").write_text(f'# settings\nKEY = "{TOKEN}"\n')
    (repo / "package-lock.json").write_text('{"changed": true}\n')
    head = _commit(repo, "add checkout")
    git("update-ref", f"refs/pull/{NUMBER}/head", head, cwd=repo)
    git("checkout", "-q", "main", cwd=repo)
    return repo, head


def push_again(repo: Path) -> str:
    """One more commit on the pull request: another eval, on line 7 of app/run.py."""
    git("checkout", "-q", "feature", cwd=repo)
    with (repo / "app" / "run.py").open("a") as fh:
        fh.write("def newer(z):\n    return eval(z)\n")
    head = _commit(repo, "more")
    git("update-ref", f"refs/pull/{NUMBER}/head", head, cwd=repo)
    git("checkout", "-q", "main", cwd=repo)
    return head


def _sbom(*purls: str, dev: tuple[str, ...] = ()) -> str:
    parts = [{"type": "library", "name": p, "purl": p} for p in purls]
    parts += [{"type": "library", "name": p, "purl": p, "scope": "excluded"} for p in dev]
    return json.dumps({"bomFormat": "CycloneDX", "components": parts})


BASE_SBOM = _sbom("pkg:npm/express@4.19.2", "pkg:npm/left-pad@1.3.0", dev=("pkg:npm/jest@29.0.0",))
HEAD_SBOM = _sbom("pkg:npm/express@5.0.0", "pkg:npm/lodash@4.17.15", dev=("pkg:npm/jest@29.0.0",))


def _osv(root: str) -> str:
    """lodash 4.17.15 (new in the pull request) and jest 29.0.0 (there before) both have holes."""
    report = json.loads((FIX / "osv.json").read_text())
    result = report["results"][0]
    result["source"]["path"] = str(Path(root) / "package-lock.json")
    old = json.loads(json.dumps(result["packages"][0]))
    old["package"] = {"name": "jest", "version": "29.0.0", "ecosystem": "npm"}
    result["packages"].append(old)
    return json.dumps(report)


def fake_tools(monkeypatch: pytest.MonkeyPatch, *, installed: bool = True) -> list[list[str]]:
    """The scanners answer from fixed output (or aren't installed). Returns the commands run."""
    calls: list[list[str]] = []

    def run_tool(cmd: list[str], ok_codes: tuple[int, ...] = (0, 1)) -> str | None:
        calls.append(cmd)
        if not installed:
            return None
        if cmd[0] == secret_tool.name():
            commits = cmd[-1].removeprefix("--log-opts=")
            assert re.fullmatch(r"[0-9a-f]{40}\.\.[0-9a-f]{40}", commits), cmd
            leak = {
                "RuleID": "github-pat",
                "File": "config.py",
                "Commit": commits.split("..")[1],
                "StartLine": 2,
                "EndLine": 2,
                "Match": "REDACTED",
                "Secret": "REDACTED",
            }
            return json.dumps([leak])
        if cmd[0] == "trivy":
            assert "cyclonedx" in cmd and "--offline-scan" in cmd
            return BASE_SBOM if Path(cmd[-1]).name == "base" else HEAD_SBOM
        if cmd[0] == "osv-scanner":
            return _osv(cmd[-1])
        return None

    def bandit(root: Path, files: list[str], tests: list[str]) -> RunOut | None:
        calls.append(["bandit", *files])
        if not installed:
            return None
        source = (root / "app/run.py").read_text().splitlines()
        evals = [n for n, text in enumerate(source, 1) if "eval(" in text]  # old and new alike
        return RunOut(
            hits=[Hit("bandit", "B307", "app/run.py", n, "MEDIUM", "HIGH") for n in evals]
        )

    monkeypatch.setattr(code_scan, "run_tool", run_tool)
    monkeypatch.setattr(code_patterns, "run_bandit", bandit)
    monkeypatch.setattr(
        code_patterns, "run_opengrep", lambda root, files, work: RunOut() if installed else None
    )
    return calls


class FakeGitHub:
    """The repo, its commit statuses, the pull request's comments and its reviews."""

    def __init__(self, router: respx.Router) -> None:
        self.private = True
        self.deny: set[str] = set()  # "statuses", "comments" or "reviews": answered with a 403
        self.statuses: list[dict[str, Any]] = []
        self.comments: dict[int, str] = {}
        self.comment_posts = 0
        self.reviews: list[dict[str, Any]] = []
        router.get(BASE).mock(side_effect=self._repo)
        router.post(url__regex=rf"^{re.escape(BASE)}/statuses/(?P<sha>[0-9a-f]+)$").mock(
            side_effect=self._status
        )
        router.post(f"{BASE}/issues/{NUMBER}/comments").mock(side_effect=self._comment)
        router.patch(url__regex=rf"^{re.escape(BASE)}/issues/comments/(?P<cid>\d+)$").mock(
            side_effect=self._edit
        )
        router.post(f"{BASE}/pulls/{NUMBER}/reviews").mock(side_effect=self._review)

    def _denied(self, what: str) -> httpx.Response | None:
        if what not in self.deny:
            return None
        return httpx.Response(
            403, json={"message": "Resource not accessible by personal access token"}
        )

    def _repo(self, request: httpx.Request) -> httpx.Response:
        body = {"full_name": REPO, "private": self.private, "default_branch": "main", "size": 10}
        return httpx.Response(200, json=body)

    def _status(self, request: httpx.Request, sha: str) -> httpx.Response:
        if (no := self._denied("statuses")) is not None:
            return no
        self.statuses.append({"sha": sha, **json.loads(request.content)})
        return httpx.Response(201, json={})

    def _comment(self, request: httpx.Request) -> httpx.Response:
        if (no := self._denied("comments")) is not None:
            return no
        self.comment_posts += 1
        cid = 500 + self.comment_posts
        self.comments[cid] = json.loads(request.content)["body"]
        return httpx.Response(201, json={"id": cid})

    def _edit(self, request: httpx.Request, cid: str) -> httpx.Response:
        if int(cid) not in self.comments:
            return httpx.Response(404, json={})
        self.comments[int(cid)] = json.loads(request.content)["body"]
        return httpx.Response(200, json={"id": int(cid)})

    def _review(self, request: httpx.Request) -> httpx.Response:
        if (no := self._denied("reviews")) is not None:
            return no
        self.reviews.append(json.loads(request.content))
        return httpx.Response(200, json={"id": 1})

    def sent(self) -> str:
        """Everything written to GitHub, as one text."""
        return json.dumps([self.statuses, self.comments, self.reviews])


def review_app(db: Session, **over: Any) -> App:
    set_setting(db, "github_token", "github_pat_TESTTOKEN123")
    fields: dict[str, Any] = {
        "name": "Shop",
        "url": "https://shop.example",
        "host": "shop.example",
        "status": "active",
        "project_id": default_project(db).id,
        "repo": REPO,
        "pr_review": True,
    }
    app = App(**{**fields, **over})
    db.add(app)
    db.commit()
    return app


def queue_review(db: Session, app: App, head: str, **over: Any) -> ChangeReview:
    fields: dict[str, Any] = {
        "app_id": app.id,
        "repo": REPO,
        "number": NUMBER,
        "title": "Add checkout",
        "head_sha": head,
        "base_ref": "main",
    }
    review = ChangeReview(**{**fields, **over})
    db.add(review)
    db.flush()
    enqueue(db, KIND, {"app_id": app.id, "review_id": review.id}, heavy=True, max_attempts=1)
    db.commit()
    return review
