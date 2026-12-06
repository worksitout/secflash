"""Tests for the code scan: reading OSV-Scanner, gitleaks and Trivy output (real output from a
sample repo, in tests/fixtures/code_scan), and the whole job on a local git repo with GitHub's API
mocked. Where a scanner is installed (CI) its real findings are checked; elsewhere the job must say
it isn't installed and leave old findings open. An empty repo or a missing branch ends the job with
a plain reason, never retried and never cloned.

Uses: worker.jobs (code_scan, code_deps), respx, git. Used by: pytest.
"""

import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
import respx
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, App, CheckResult, Finding, FindingEvent, Job, Scan
from app.services.github import API
from app.services.scans import ScanRefused, cancel_scan
from tests.helpers import client, setup_admin
from worker.jobs import code_deps, code_github, code_scan, secret_head, secret_tool
from worker.jobs.base import JobSkipped
from worker.jobs.threats.inventory import norm_name
from worker.main import run_one

FIX = Path(__file__).parent / "fixtures" / "code_scan"
REPO = "me/shop"


def test_osv_one_finding_per_package() -> None:
    report = json.loads((FIX / "osv.json").read_text())
    groups = report["results"][0]["packages"][0]["groups"]
    out = code_deps.osv_findings(report, REPO, "/repo")
    assert len(out) == 1
    f = out[0]
    assert f.check_id == "code.dependency" and f.category == "code"
    assert f.title == f"lodash 4.17.15 has {len(groups)} known security holes"
    assert f.location == "me/shop/package-lock.json#npm:lodash"
    assert f.severity == "critical"  # highest CVSS 8.1
    # One advisory is only fixed in 4.18.0, so that is the version that fixes them all.
    assert "4.17.21" in f.evidence["fixed_in"] and f.evidence["fixed_in"][-1] == "4.18.0"
    assert "Update lodash to 4.18.0 or later" in f.fix


def test_dependency_holes_rank_by_what_ships() -> None:
    report = json.loads((FIX / "osv.json").read_text())
    (f,) = code_deps.osv_findings(report, REPO, "/repo")
    key = ("npm", "lodash", "4.17.15")
    (dev,) = code_deps.rank_by_exposure([f], {key}, set(), norm_name)
    assert dev.severity == "medium" and dev.evidence["dev_only"] is True
    assert "Dev only" in (dev.summary or "") and "on_live_site" not in dev.evidence
    # retire.js saw the same version on the live site: shipped after all, one step higher.
    low = f.model_copy(update={"severity": "medium"})
    (live,) = code_deps.rank_by_exposure([low], {key}, {key}, norm_name)
    assert live.severity == "critical" and live.evidence["on_live_site"] is True
    assert "dev_only" not in live.evidence and "Also on the live site" in (live.summary or "")
    # Another version on the site, or a package that ships: unchanged.
    other = {("npm", "lodash", "4.17.21")}
    assert code_deps.rank_by_exposure([f], other, other, norm_name) == [f]
    # Critical can't go higher, info can't go lower; the KEV finding keeps its severity.
    kev = f.model_copy(update={"check_id": "code.exploited"})
    (k,) = code_deps.rank_by_exposure([kev], {key}, set(), norm_name)
    assert k.severity == "critical" and k.evidence["dev_only"] is True
    info = f.model_copy(update={"severity": "info"})
    assert code_deps.rank_by_exposure([info], {key}, set(), norm_name)[0].severity == "info"


def test_gitleaks_keeps_no_secret_and_no_email() -> None:
    report = json.loads((FIX / "gitleaks.json").read_text())
    (f,) = code_scan.gitleaks_findings(report, REPO)
    assert f.check_id == "code.secret.github-pat" and f.severity == "critical"
    assert f.location == "me/shop/config.js#4c660e49fd3e:1"
    assert f.evidence["link"].startswith("https://github.com/me/shop/blob/4c660e49")
    stored = json.dumps(f.evidence)
    assert "test@example.com" not in stored and "Secret" not in stored


def test_gitleaks_text_follows_the_newest_commit() -> None:
    report = json.loads((FIX / "gitleaks.json").read_text())
    (head,) = code_scan.gitleaks_findings(report, REPO, [True])
    assert head.severity == "critical" and head.evidence["in_newest_commit"] is True
    assert "remove it from the file" in head.fix and "still in this file" in head.summary
    (past,) = code_scan.gitleaks_findings(report, REPO, [False])
    # A leaked provider key is leaked even when only in history; only the fix text differs.
    assert past.severity == "critical" and past.evidence["in_newest_commit"] is False
    assert "optional" in past.fix and "remove it from the file" not in past.fix
    (unknown,) = code_scan.gitleaks_findings(report, REPO, [None])
    assert unknown.severity == "critical" and "in_newest_commit" not in unknown.evidence


TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _sha(repo: Path) -> str:
    return subprocess.run(  # noqa: S603
        ["git", "-C", str(repo), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _leak(commit: str, file: str = "config.js", line: int = 2, match: str = "REDACTED") -> dict:
    return {
        "RuleID": "github-pat",
        "File": file,
        "Commit": commit,
        "StartLine": line,
        "EndLine": line,
        "Match": match,
        "Secret": "REDACTED",
    }


def test_secret_still_in_newest_commit(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    repo = tmp_path / "r"
    repo.mkdir()
    _git("init", "-q", "-b", "main", cwd=repo)
    _git("config", "user.email", "dev@example.com", cwd=repo)
    _git("config", "user.name", "Dev", cwd=repo)
    (repo / "config.js").write_text(f'// config\nconst t = "{TOKEN}";\n')
    (repo / "other.js").write_text(f'const k = "{TOKEN}";\n')
    _git("add", "-A", cwd=repo)
    _git("commit", "-qm", "first", cwd=repo)
    first = _sha(repo)
    # The key moved two lines down in config.js and was deleted from other.js.
    (repo / "config.js").write_text(f'// config\n// more\n\nconst t = "{TOKEN}";\n')
    (repo / "other.js").write_text("const k = process.env.K;\n")
    _git("commit", "-qam", "second", cwd=repo)
    assert secret_head.still_in_head(repo, _leak(first)) is True
    assert secret_head.still_in_head(repo, _leak(first, "other.js", 1)) is False
    # The redacted match works as a template when the rule can't find it.
    templ = _leak(first, "other.js", 1, 'k = "REDACTED"')
    templ["RuleID"] = "no-such-rule"
    assert secret_head.still_in_head(repo, templ) is False
    # Nothing to go on, an unknown commit, or a path outside the repo: can't tell.
    templ["Match"] = "REDACTED"
    assert secret_head.still_in_head(repo, templ) is None
    assert secret_head.still_in_head(repo, _leak("0" * 40)) is None
    assert secret_head.still_in_head(repo, _leak(first, "../outside.js")) is None
    reads = secret_head.read_all(repo, [_leak(first), _leak(first, "other.js", 1)])
    assert [r.in_head for r in reads] == [True, False]
    (gone, kept) = code_scan.gitleaks_findings(
        [_leak(first, "other.js", 1), _leak(first)], REPO, [False, True]
    )
    assert TOKEN not in json.dumps([gone.model_dump(), kept.model_dump()])


def test_trivy_failed_rules_only() -> None:
    report = json.loads((FIX / "trivy.json").read_text())
    out = {f.check_id: f for f in code_scan.trivy_findings(report, REPO)}
    assert set(out) == {"code.config.DS-0002", "code.config.DS-0026"}
    assert out["code.config.DS-0002"].severity == "medium"  # HIGH
    assert out["code.config.DS-0026"].severity == "info"  # LOW
    assert out["code.config.DS-0002"].location == "me/shop/Dockerfile"


def _git(*args: str, cwd: Path) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)  # noqa: S603, S607


@pytest.fixture
def local_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repo with an old lodash, a root Dockerfile and a token committed then deleted."""
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    repo = tmp_path / "origin"
    repo.mkdir()
    _git("init", "-q", "-b", "main", cwd=repo)
    _git("config", "user.email", "dev@example.com", cwd=repo)
    _git("config", "user.name", "Dev", cwd=repo)
    (repo / "package-lock.json").write_text(
        json.dumps(
            {
                "name": "s",
                "version": "1.0.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "s", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
                    "node_modules/lodash": {"version": "4.17.15"},
                },
            }
        )
    )
    (repo / "Dockerfile").write_text('FROM node:18\nCOPY . /app\nCMD ["node", "/app/i.js"]\n')
    (repo / "config.js").write_text(
        'const t = "ghp_' + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '";\n'
    )
    workflows = repo / ".github" / "workflows"
    workflows.mkdir(parents=True)
    (workflows / "ci.yml").write_text((FIX / "bad-workflow.yml").read_text(encoding="utf-8"))
    servers = {"docs": {"command": "npx", "args": ["-y", "docs-server"]}}
    (repo / ".mcp.json").write_text(json.dumps({"mcpServers": servers}))
    _git("add", "-A", cwd=repo)
    _git("commit", "-qm", "first", cwd=repo)
    _git("rm", "-q", "config.js", cwd=repo)
    _git("commit", "-qm", "remove token", cwd=repo)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(repo))
    return repo


@respx.mock
def test_job_on_a_local_repo(db: Session, local_repo: Path) -> None:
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
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
    db.add(
        Finding(
            app_id=app["id"],
            fingerprint="old",
            source="code_scan",
            check_id="code.secret.old-rule",
            category="code",
            severity="critical",
            title="old",
            location=f"{REPO}/x#1",
            first_seen=db.get(App, app["id"]).created_at,  # type: ignore[union-attr]
            last_seen=db.get(App, app["id"]).created_at,  # type: ignore[union-attr]
            status="open",
        )
    )
    db.add(
        Finding(
            app_id=app["id"],
            fingerprint="old-workflow",
            source="code_scan",
            check_id="code.workflow.old-audit",
            category="code",
            severity="medium",
            title="old workflow",
            location=f"{REPO}/.github/workflows/old.yml#old-audit",
            first_seen=db.get(App, app["id"]).created_at,  # type: ignore[union-attr]
            last_seen=db.get(App, app["id"]).created_at,  # type: ignore[union-attr]
            status="open",
        )
    )
    db.commit()
    c.post("/api/scans", json={"app_id": app["id"], "kinds": ["code_scan"]})
    while run_one(db):
        pass
    result = db.query(CheckResult).filter_by(app_id=app["id"], source="code_scan").one()
    head = subprocess.run(  # noqa: S603
        ["git", "-C", str(local_repo), "rev-parse", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert result.data["commit"] == head
    db.expire_all()
    assert db.get(App, app["id"]).repo_last_sha == head  # type: ignore[union-attr]
    old = db.query(Finding).filter_by(fingerprint="old").one()
    found = {f.check_id for f in db.query(Finding).filter_by(app_id=app["id"])}
    if shutil.which(secret_tool.name()):  # betterleaks, or gitleaks where only that is installed
        assert "code.secret.github-pat" in found
        assert old.status == "fixed"  # the key scanner ran and no longer sees it
        # The token was deleted in the second commit: only in history, so medium and "rotate".
        leak = db.query(Finding).filter_by(check_id="code.secret.github-pat").one()
        assert leak.severity == "medium" and leak.evidence["in_newest_commit"] is False
    else:
        assert result.data["scanners"][secret_tool.name()] == "not installed"
        assert old.status == "open"  # a scanner that didn't run proves nothing
    if shutil.which("trivy"):
        assert "code.config.DS-0002" in found
    old_workflow = db.query(Finding).filter_by(fingerprint="old-workflow").one()
    if shutil.which("zizmor"):
        assert "code.workflow.template-injection" in found
        assert old_workflow.status == "fixed"
    else:
        assert result.data["scanners"]["zizmor"] == "not installed"
        assert old_workflow.status == "open"
    # The agent config file is read with no tool: one server with no fixed version, two passes.
    assert result.data["scanners"]["agent config"] == "ran: 1 file, 1 found"
    agents = {
        f.check_id: f.severity
        for f in db.query(Finding).filter_by(app_id=app["id"])
        if f.check_id.startswith("code.agent.")
    }
    assert agents == {"code.agent.unpinned": "medium"}  # passes aren't stored as issues
    assert "A1b2C3d4" not in json.dumps(result.data)
    # The hole-finding rules read the same clone as text; this repo has nothing for them to flag.
    assert result.data["scanners"]["code rules"].startswith("ran: ")
    assert not [f for f in found if f.startswith("code.rule.")]
    # Setup files (worker.jobs.cloud_setup): the Dockerfile runs as root, said once: by Trivy
    # where it ran, else by our own check. Its base image is never pulled in a test.
    assert result.data["scanners"]["setup files"].startswith("ran: 1 file, ")
    assert len(found & {"code.config.DS-0002", "code.container.root"}) == 1
    (image,) = result.data["setup"]["images"]
    assert (image["file"], image["image"], image["state"]) == ("Dockerfile", "node:18", "failed")
    # Deep image scans are on unless an admin turned them off, and the try's cost is noted.
    assert result.data["scanners"]["base images"].startswith(
        "ran: 1 read with libraries, keys and settings, "
    )
    assert result.data["setup"]["image_reads"]["deep"] is True
    assert "code.image.holes" not in found


@respx.mock
def test_job_takes_over_the_row_stored_per_place(
    db: Session, local_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first scan after keys were grouped: the row an older version stored for the key's
    place becomes the key's row. Not fixed, not new, no event, no alert. gitleaks' report is
    given (it isn't installed everywhere); the key is read back from the real clone."""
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
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
    first = subprocess.run(  # noqa: S603
        ["git", "-C", str(local_repo), "rev-list", "--max-parents=0", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    leak = _leak(first, line=1)
    (old,) = code_scan.gitleaks_findings([leak], REPO, [False])
    assert old.location == f"{REPO}/config.js#{first[:12]}:1"
    created = db.get(App, app["id"]).created_at  # type: ignore[union-attr]
    row = Finding(
        app_id=app["id"],
        fingerprint=old.fingerprint(app["id"]),
        source="code_scan",
        check_id=old.check_id,
        category="code",
        severity="critical",
        title=old.title,
        location=old.location,
        evidence=old.evidence,
        first_seen=created,
        last_seen=created,
        status="open",
    )
    db.add(row)
    db.flush()
    db.add(FindingEvent(finding_id=row.id, kind="first_seen", at=created))
    db.commit()
    row_id = row.id
    real = code_scan.run_tool

    def run_tool(cmd: list[str], ok_codes: tuple[int, ...] = (0, 1)) -> str | None:
        return json.dumps([leak]) if cmd[0] == secret_tool.name() else real(cmd, ok_codes)

    monkeypatch.setattr(code_scan, "run_tool", run_tool)
    c.post("/api/scans", json={"app_id": app["id"], "kinds": ["code_scan"]})
    while run_one(db):
        pass
    db.expire_all()
    result = db.query(CheckResult).filter_by(app_id=app["id"], source="code_scan").one()
    assert result.data["scanners"][secret_tool.name()] == "ran: 1 found"
    (key,) = db.query(Finding).filter(Finding.check_id.like("code.secret.%")).all()
    assert key.id == row_id and key.status == "open" and key.first_seen == created
    assert key.location.startswith(f"{REPO}#key:") and len(key.location) == len(REPO) + 21
    assert key.title == "A github-pat was committed in config.js"
    assert key.evidence["places_count"] == 1 and key.evidence["in_newest_commit"] is False
    events = db.query(FindingEvent).filter_by(finding_id=row_id).all()
    assert [e.kind for e in events] == ["first_seen"]
    assert not db.query(Alert).filter_by(finding_id=row_id).all()
    assert result.data["scope"]["hidden"] == 0
    assert "A1b2C3d4" not in json.dumps([result.data, key.evidence, key.location])


@respx.mock
def test_job_asks_a_keys_service_only_with_key_checks_on(
    db: Session, local_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Key checks are off until an admin turns them on: the key scanner's command then carries
    --validation, and the finding says what the key's service answered. Betterleaks' report is
    given (it isn't installed everywhere, and no test may send a key anywhere)."""
    monkeypatch.delenv(secret_tool.ENV, raising=False)
    monkeypatch.setattr(secret_tool, "name", lambda: secret_tool.BETTERLEAKS)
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
    app = c.post("/api/apps", json={"url": "https://shop.example"}).json()
    assert c.patch(f"/api/apps/{app['id']}", json={"repo": REPO}).status_code == 200
    first = subprocess.run(  # noqa: S603
        ["git", "-C", str(local_repo), "rev-list", "--max-parents=0", "HEAD"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    leak = {**_leak(first, line=1), "ValidationStatus": "valid", "ValidationMeta": {"x": "who"}}
    asked: list[list[str]] = []
    real = code_scan.run_tool

    def run_tool(cmd: list[str], ok_codes: tuple[int, ...] = (0, 1)) -> str | None:
        if cmd[0] != secret_tool.BETTERLEAKS:
            return real(cmd, ok_codes)
        asked.append(cmd)
        return json.dumps([leak])

    monkeypatch.setattr(code_scan, "run_tool", run_tool)

    def scan() -> tuple[CheckResult, Finding]:
        c.post("/api/scans", json={"app_id": app["id"], "kinds": ["code_scan"]})
        while run_one(db):
            pass
        db.expire_all()
        result = (
            db.query(CheckResult)
            .filter_by(app_id=app["id"], source="code_scan")
            .order_by(CheckResult.id.desc())
            .first()
        )
        assert result is not None
        (key,) = db.query(Finding).filter(Finding.check_id.like("code.secret.%")).all()
        return result, key

    result, key = scan()
    assert "--validation" not in asked[-1] and "key_status" not in key.evidence
    assert result.data["scanners"]["betterleaks"] == "ran: 1 found"
    was = key.severity  # only in the history

    assert c.put("/api/settings/key-checks", json={"live": True}).json() == {"live": True}
    result, key = scan()
    assert "--validation" in asked[-1] and "--redact" in asked[-1]
    assert key.evidence["key_status"] == "works" and key.severity == "critical"
    assert result.data["scanners"]["betterleaks"] == (
        "ran: 1 found; keys checked: 1 still works, 0 revoked, 0 not checked"
    )
    assert "who" not in json.dumps([result.data, key.evidence])

    assert c.put("/api/settings/key-checks", json={"live": False}).json() == {"live": False}
    result, key = scan()
    assert "--validation" not in asked[-1] and "key_status" not in key.evidence
    assert key.severity == was

    # A decoy key: once its issue is marked expected, its kind of key is never sent to the
    # service again. The asking run leaves that rule out; a second run finds it without asking.
    assert c.put("/api/settings/key-checks", json={"live": True}).json() == {"live": True}
    key.status = "expected"
    db.commit()
    rule = key.check_id.removeprefix("code.secret.")
    plain_leak = {k: v for k, v in leak.items() if not k.startswith("Validation")}

    def split_runs(cmd: list[str], ok_codes: tuple[int, ...] = (0, 1)) -> str | None:
        if cmd[0] != secret_tool.BETTERLEAKS:
            return real(cmd, ok_codes)
        asked.append(cmd)
        if "--validation" in cmd:
            return "[]" if rule in cmd else json.dumps([leak])  # the rule is off in this run
        return json.dumps([plain_leak])

    monkeypatch.setattr(code_scan, "run_tool", split_runs)
    before = len(asked)
    result, key = scan()
    asking, plain = asked[before:]
    assert "--validation" in asking and asking[asking.index("--disable-rule") + 1] == rule
    assert "--validation" not in plain and plain[plain.index("--enable-rule") + 1] == rule
    assert key.status == "expected" and key.evidence.get("key_status") != "works"
    assert "keys checked: 0 still work," in result.data["scanners"]["betterleaks"]


def test_no_repo_means_no_code_scan(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": "https://norepo.example"}).json()
    r = c.post("/api/scans", json={"app_id": app["id"], "kinds": ["code_scan"]})
    assert r.status_code == 400 and "GitHub repo" in r.json()["detail"]
    full = c.post("/api/scans", json={"app_id": app["id"], "kind": "full"}).json()
    kinds = {j["kind"] for j in c.get(f"/api/scans/{full['id']}").json()["jobs"]}
    assert "code_scan" not in kinds and "headers" in kinds


@respx.mock
def test_new_commit_triggers_a_code_scan(db: Session) -> None:
    from worker.main import poll_repo_commits

    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    respx.get(f"{API}/repos/{REPO}").mock(
        return_value=httpx.Response(200, json={"full_name": REPO, "default_branch": "main"})
    )
    commits = respx.get(f"{API}/repos/{REPO}/commits/main").mock(
        return_value=httpx.Response(200, json={"sha": "aaa111"})
    )
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    c.patch(f"/api/apps/{app_id}", json={"repo": REPO})
    assert poll_repo_commits(db) == 0  # code never scanned yet: not polled
    app = db.get(App, app_id)
    assert app is not None
    app.repo_last_sha = "aaa111"
    db.commit()
    assert poll_repo_commits(db) == 0  # same commit
    commits.mock(return_value=httpx.Response(200, json={"sha": "bbb222"}))
    assert poll_repo_commits(db) == 1
    scans = c.get("/api/scans", params={"app_id": app_id}).json()
    assert scans[0]["trigger"] == "commit"
    assert poll_repo_commits(db) == 0  # one already queued


def _repo_app(db: Session) -> tuple[TestClient, int, respx.Route]:
    """An app whose code was scanned at aaa111; GitHub's head is bbb222."""
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    respx.get(f"{API}/repos/{REPO}").mock(
        return_value=httpx.Response(200, json={"full_name": REPO, "default_branch": "main"})
    )
    commits = respx.get(f"{API}/repos/{REPO}/commits/main").mock(
        return_value=httpx.Response(200, json={"sha": "bbb222"})
    )
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    c.patch(f"/api/apps/{app_id}", json={"repo": REPO})
    db.get_one(App, app_id).repo_last_sha = "aaa111"
    db.commit()
    return c, app_id, commits


def _end_scan(db: Session, app_id: int, how: str) -> None:
    scan = db.scalars(select(Scan).where(Scan.app_id == app_id)).one()
    if how == "cancelled":
        cancel_scan(db, scan)
    else:
        scan.status = "failed"
    db.commit()


@respx.mock
@pytest.mark.parametrize("how", ["cancelled", "failed"])
def test_a_commit_scan_that_didnt_finish_doesnt_start_again(db: Session, how: str) -> None:
    from worker.main import poll_repo_commits

    _, app_id, commits = _repo_app(db)
    assert poll_repo_commits(db) == 1
    _end_scan(db, app_id, how)
    assert poll_repo_commits(db) == 0  # that commit had its try
    assert db.get_one(App, app_id).repo_last_sha == "aaa111"  # and it still wasn't scanned
    commits.mock(return_value=httpx.Response(200, json={"sha": "ccc333"}))
    assert poll_repo_commits(db) == 1


@respx.mock
def test_a_refused_scan_doesnt_count_as_a_try(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    import worker.main as worker_main
    import worker.scheduling as worker_scheduling

    _, app_id, _ = _repo_app(db)

    def refuse(*_a: object, **_k: object) -> None:
        raise ScanRefused("busy")

    monkeypatch.setattr(worker_scheduling, "create_scan", refuse)
    assert worker_main.poll_repo_commits(db) == 0
    monkeypatch.undo()
    db.expire_all()
    assert db.get_one(App, app_id).repo_tried_sha is None


@respx.mock
def test_changing_the_repo_forgets_the_commit_tried(db: Session) -> None:
    from worker.main import poll_repo_commits

    c, app_id, _ = _repo_app(db)
    assert poll_repo_commits(db) == 1
    assert db.get_one(App, app_id).repo_tried_sha == "bbb222"
    assert c.patch(f"/api/apps/{app_id}", json={"repo": ""}).status_code == 200
    db.expire_all()
    assert db.get_one(App, app_id).repo_tried_sha is None


def _scan_code(db: Session, monkeypatch: pytest.MonkeyPatch, branches: list[dict[str, str]]) -> Job:
    """Run a code scan of an app whose default branch "main" GitHub doesn't have; `branches` is
    the repo's branch list. Cloning must never be tried."""
    c = client()
    setup_admin(c)
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    respx.get(f"{API}/repos/{REPO}").mock(
        return_value=httpx.Response(
            200, json={"full_name": REPO, "default_branch": "main", "size": 0}
        )
    )
    respx.get(f"{API}/repos/{REPO}/branches/main").mock(
        return_value=httpx.Response(404, json={"message": "Branch not found"})
    )
    respx.get(f"{API}/repos/{REPO}/branches").mock(return_value=httpx.Response(200, json=branches))

    def no_clone(*_a: object, **_k: object) -> str:
        raise AssertionError("cloned anyway")

    monkeypatch.setattr(code_github, "clone", no_clone)
    app_id = c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"]
    assert c.patch(f"/api/apps/{app_id}", json={"repo": REPO}).status_code == 200
    scan_id = c.post("/api/scans", json={"app_id": app_id, "kinds": ["code_scan"]}).json()["id"]
    while run_one(db):
        pass
    job = db.query(Job).filter_by(scan_id=scan_id, kind="code_scan").one()
    assert db.query(CheckResult).filter_by(app_id=app_id, source="code_scan").count() == 0
    return job


@respx.mock
def test_empty_repo_says_so_and_is_not_retried(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    job = _scan_code(db, monkeypatch, branches=[])
    assert job.status == "failed"
    assert job.attempts == job.max_attempts  # no retry
    assert job.last_error == code_github.EMPTY_REPO
    assert "Traceback" not in job.last_error


@respx.mock
def test_missing_branch_says_which(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    job = _scan_code(db, monkeypatch, branches=[{"name": "trunk"}])
    assert job.status == "failed" and job.attempts == job.max_attempts
    assert job.last_error == code_github.missing_branch(REPO, "main")


def test_clone_of_an_empty_repo_is_a_plain_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the repo is emptied between the API check and the clone, git's error becomes the same
    plain reason instead of a retried failure."""
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    origin = tmp_path / "empty"
    origin.mkdir()
    _git("init", "-q", "-b", "main", cwd=origin)
    monkeypatch.setattr(code_github, "clone_url", lambda name: str(origin))
    with pytest.raises(JobSkipped) as err:
        code_github.clone(REPO, "main", tmp_path / "out", "github_pat_TEST")
    assert str(err.value) in (code_github.EMPTY_REPO, code_github.missing_branch(REPO, "main"))
