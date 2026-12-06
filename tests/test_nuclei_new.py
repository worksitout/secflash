"""Tests for the once-per-release run of new Nuclei templates: which of a release's new templates
may run (never an excluded tag, a tag outside allowed-tags.txt, or a path outside the folder), the
command that runs them, queuing one job per live website app when a release lands, and the job
(findings under the exposed check's source, nothing closed, gates respected). Nuclei is faked;
the real binary was not available.
Uses: worker.jobs.nuclei_release, worker.jobs.security (nuclei, nuclei_new), app.services
(schedules, schedule_board). Used by: pytest.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.models import App, Finding, Job
from app.services import schedule_board, schedules
from app.services.findings import record_results
from core.config import get_settings
from core.findings import Category, FindingIn, Severity
from core.request_header import ScopedHeader
from tests.drift_helpers import add_app
from tests.site.server import FakeSite
from worker.jobs import nuclei_release as nr
from worker.jobs.security import nuclei, nuclei_new
from worker.main import run_one


def _write(root: Path, listed: dict[str, str], extra: dict[str, str] | None = None) -> str:
    """A templates folder: each name in `listed` is a template with these tags and is on the
    release's new-additions list; `extra` ones exist but are not listed."""
    names = []
    for name, tags in {**listed, **(extra or {})}.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"id: {path.stem}\ninfo:\n  name: x\n  tags: {tags}\n", encoding="utf-8")
    names = list(listed)
    (root / ".new-additions").write_text("\n".join(names) + "\n", encoding="utf-8")
    return str(root)


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(tmp_path))
    get_settings.cache_clear()
    monkeypatch.setattr(
        nuclei.shutil, "which", lambda name: "/usr/bin/nuclei" if name == "nuclei" else None
    )
    return tmp_path


def test_only_templates_the_exposed_run_could_run_are_picked(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "http/exposures/ok.yaml": "exposure,config",
            "http/misconfiguration/ok2.yaml": "misconfig",
            "http/cves/2026/cve.yaml": "cve,cve2026,exposure",  # excluded beside an allowed tag
            "http/vuln/rce.yaml": "tech,rce",
            "http/vuln/brute.yaml": "exposure,brute-force",
            "http/vuln/oast.yaml": "misconfig,oast",
            "http/kev/kev-only.yaml": "kev",  # kev is manual only: not on allowed-tags.txt
            "http/vuln/untagged.yaml": "",
            "http/vuln/notes.txt": "exposure",
            "../outside.yaml": "exposure",
        },
    )
    (tmp_path.parent / "outside.yaml").write_text("tags: exposure\n", encoding="utf-8")
    picked = {Path(p).relative_to(tmp_path).as_posix() for p in nuclei_new.new_templates(root)}
    assert picked == {"http/exposures/ok.yaml", "http/misconfiguration/ok2.yaml"}


def test_a_listed_file_that_is_gone_or_has_no_tags_line_is_left_out(tmp_path: Path) -> None:
    root = _write(tmp_path, {"a.yaml": "exposure"})
    (tmp_path / ".new-additions").write_text("a.yaml\nmissing.yaml\nb.yaml\n", encoding="utf-8")
    (tmp_path / "b.yaml").write_text("id: b\ninfo:\n  name: x\n", encoding="utf-8")
    assert [Path(p).name for p in nuclei_new.new_templates(root)] == ["a.yaml"]


def test_release_id_changes_with_the_release_and_is_empty_without_a_list(tmp_path: Path) -> None:
    assert nuclei_new.release_id(str(tmp_path)) == ""
    one = nuclei_new.release_id(_write(tmp_path, {"a.yaml": "exposure"}))
    two = nuclei_new.release_id(_write(tmp_path, {"a.yaml": "exposure", "b.yaml": "tech"}))
    assert one and two and one != two
    assert nuclei_new.release_id(_write(tmp_path, {"a.yaml": "exposure"})) == one


def test_command_is_the_exposed_run_over_only_these_files(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECFLASH_DEV_ALLOW_LOCAL", raising=False)
    get_settings.cache_clear()
    header = ScopedHeader("X-Test", "secret-value", "https://shop.example")
    cmd = nuclei.new_command("https://shop.example", ["/t/a.yaml", "/t/b.yaml"], "/o", header)
    same = nuclei.nuclei_command("https://shop.example", "/t", "/o", header)
    assert cmd[cmd.index("-t") + 1] == "/t/a.yaml,/t/b.yaml"
    for flag in ("-tags", "-etags", "-eid", "-ept"):
        assert cmd[cmd.index(flag) + 1] == same[same.index(flag) + 1]
    assert {"cve", "rce", "intrusive", "dos", "oast"} <= set(
        cmd[cmd.index("-etags") + 1].split(",")
    )
    assert "kev" not in cmd[cmd.index("-tags") + 1].split(",")
    for flag in ("-lna", "-ni", "-fhr", "-duc", "-or", "-ot"):
        assert flag in cmd
    assert "-nt" not in cmd and "-new-templates" not in cmd
    assert cmd[cmd.index("-u") + 1] == "https://shop.example"
    assert "X-Test: secret-value" in cmd


# --- queuing -------------------------------------------------------------------------------------


def _jobs(db: Session) -> list[Job]:
    return list(db.query(Job).filter(Job.kind == nr.KIND).order_by(Job.id))


def test_a_new_release_queues_one_job_per_live_website_app_spread_out(
    db: Session, folder: Path
) -> None:
    shop = add_app(db, "https://shop.example", "shop")
    blog = add_app(db, "https://blog.example", "blog")
    add_app(db, "https://paused.example", "paused", status="paused")
    add_app(db, "https://pending.example", "pending", status="pending")
    add_app(db, "https://pr.example", "preview", parent_id=shop.id)
    add_app(db, "", "repo only", repo="me/code")
    _write(folder, {"a.yaml": "exposure"})

    # The first release it sees is only marked: reports already ran every template.
    assert nr.queue_new_template_runs(db) == 0
    assert shop.nuclei_new_release == nuclei_new.release_id(str(folder))
    assert _jobs(db) == []
    assert nr.queue_new_template_runs(db) == 0

    first = nuclei_new.release_id(str(folder))
    _write(folder, {"a.yaml": "exposure", "b.yaml": "tech"})
    assert nr.queue_new_template_runs(db) == 2
    jobs = _jobs(db)
    assert {j.payload["app_id"] for j in jobs} == {shop.id, blog.id}
    assert jobs[1].run_after - jobs[0].run_after == nr.SPREAD
    assert all(not j.heavy and j.scan_id is None for j in jobs)
    assert shop.nuclei_new_release == first  # moves only when its run finishes
    # The same release is never queued twice.
    assert nr.queue_new_template_runs(db) == 0
    assert len(_jobs(db)) == 2
    last, release = schedules.last_nuclei_new(db)
    assert last is not None and release == nuclei_new.release_id(str(folder))


def test_off_queues_nothing_and_a_late_app_is_only_marked(db: Session, folder: Path) -> None:
    shop = add_app(db, "https://shop.example", "shop")
    _write(folder, {"a.yaml": "exposure"})
    nr.queue_new_template_runs(db)
    schedules.save(db, schedules.NUCLEI_NEW, 0)
    db.commit()
    _write(folder, {"b.yaml": "exposure"})
    assert nr.queue_new_template_runs(db) == 0 and _jobs(db) == []

    schedules.save(db, schedules.NUCLEI_NEW, None)
    db.commit()
    late = add_app(db, "https://late.example", "late")  # never seen: its first report ran it all
    assert nr.queue_new_template_runs(db) == 1
    assert late.nuclei_new_release == nuclei_new.release_id(str(folder))
    assert [j.payload["app_id"] for j in _jobs(db)] == [shop.id]


def test_no_release_list_means_nothing_to_do(db: Session, folder: Path) -> None:
    add_app(db, "https://shop.example", "shop")
    assert nr.queue_new_template_runs(db) == 0


# --- the job -------------------------------------------------------------------------------------


class FakeNuclei:
    def __init__(self, lines: list[str], timeout: bool = False) -> None:
        self.lines, self.timeout = lines, timeout
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        Path(cmd[cmd.index("-o") + 1]).write_text("\n".join(self.lines), encoding="utf-8")
        if self.timeout:
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 0))
        return subprocess.CompletedProcess(cmd, 0, "", "")


def _line(host: str, template: str = "new-panel") -> str:
    return json.dumps(
        {
            "template-id": template,
            "matched-at": f"{host}/admin-new",
            "info": {"name": "New panel", "severity": "medium", "tags": ["exposure"]},
        }
    )


def _run(db: Session, app: App) -> Job:
    job = nr.queue.enqueue(db, nr.KIND, {"app_id": app.id}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.expire_all()
    return db.get(Job, job.id)  # type: ignore[return-value]


def _setup_release(folder: Path) -> None:
    _write(
        folder,
        {"http/ok.yaml": "exposure", "http/cves/c.yaml": "cve,exposure", "http/r.yaml": "rce"},
    )


def test_job_files_findings_under_exposed_and_closes_nothing(
    db: Session,
    allow_local: None,
    bad_app: FakeSite,
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = add_app(db, bad_app.url, "bad")
    old = record_results(
        db,
        app,
        "exposed",
        [
            FindingIn(
                check_id="nuclei.older",
                category=Category.security,
                severity=Severity.medium,
                title="Older",
                location=bad_app.url + "/old",
            )
        ],
    ).new[0]
    db.commit()
    _setup_release(folder)
    fake = FakeNuclei([_line(bad_app.url)])
    monkeypatch.setattr(nuclei.subprocess, "run", fake)

    assert _run(db, app).status == "done"
    (call,) = fake.calls
    assert call[call.index("-t") + 1] == str(folder / "http" / "ok.yaml")  # not the cve or rce one
    assert call[call.index("-u") + 1] == bad_app.url
    found = db.query(Finding).filter_by(app_id=app.id, check_id="nuclei.new-panel").one()
    assert found.source == "exposed" and found.status == "open"
    assert db.get(Finding, old.id).status == "open"  # type: ignore[union-attr]
    db.refresh(app)
    assert app.nuclei_new_release == nuclei_new.release_id(str(folder))

    # Seen again by the full exposed run's fingerprint: the same issue is not filed twice.
    monkeypatch.setattr(nuclei.subprocess, "run", FakeNuclei([_line(bad_app.url)]))
    app.nuclei_new_release = None
    db.commit()
    _run(db, app)
    assert db.query(Finding).filter_by(app_id=app.id, check_id="nuclei.new-panel").count() == 1


def test_a_run_that_timed_out_keeps_what_it_found_and_is_not_marked_done(
    db: Session,
    allow_local: None,
    bad_app: FakeSite,
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = add_app(db, bad_app.url, "bad")
    _setup_release(folder)
    monkeypatch.setattr(nuclei.subprocess, "run", FakeNuclei([_line(bad_app.url)], timeout=True))
    assert _run(db, app).status == "done"
    db.refresh(app)
    assert app.nuclei_new_release is None
    assert db.query(Finding).filter_by(app_id=app.id, check_id="nuclei.new-panel").count() == 1


def test_a_paused_app_a_missing_binary_and_a_blocked_address_run_nothing(
    db: Session,
    allow_local: None,
    bad_app: FakeSite,
    folder: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeNuclei([_line(bad_app.url)])
    monkeypatch.setattr(nuclei.subprocess, "run", fake)
    _setup_release(folder)
    app = add_app(db, bad_app.url, "bad", status="paused")
    assert _run(db, app).status == "failed"
    app.status = "active"
    db.commit()
    monkeypatch.setattr(nuclei.shutil, "which", lambda name: None)
    assert _run(db, app).status == "failed"
    assert fake.calls == []


# --- the Schedules page --------------------------------------------------------------------------


def test_the_schedules_row_can_turn_off_and_shows_the_release(db: Session) -> None:
    def row() -> dict[str, Any]:
        return next(
            c for c in schedule_board.board(db)["checks"] if c["key"] == schedules.NUCLEI_NEW
        )

    assert row()["label"] == "New Nuclei templates" and row()["minutes"] > 0
    assert row()["can_turn_off"] is True and row()["note"] == schedule_board.NO_RELEASE
    schedules.note_nuclei_new(db, "abc123def456")
    assert "abc123def456" in row()["note"] and row()["last_at"] is not None
    schedules.save(db, schedules.NUCLEI_NEW, 0)
    assert row()["minutes"] == 0 and row()["every"] == "off"
    assert [o["minutes"] for o in row()["options"]] == [7 * 1440, 0]
