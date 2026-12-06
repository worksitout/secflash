"""Tests for zap-control's memory handling: the 1 GB heap with room for the JVM around it, the cap
set by env, and Docker's out-of-memory flag read before the container is removed. ZAP started
without its calls home, and blocked URLs listed once with a count. Then the
worker turning that flag into a plain error. And its stop endpoint (a cancelled scan): token
needed, only the fixed ZAP container running the fixed image is ever stopped. The Docker SDK is
replaced by a fake.

Uses: infra/zap-control/control.py, worker.jobs.zap, tests.conftest (fake_zap).
Used by: pytest.
"""

import importlib.util
import json
import sys
import threading
import types
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy.orm import Session

from app.models import Job
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.main import run_one


class _NotFound(Exception):
    pass


class _APIError(Exception):
    pass


class _Container:
    def __init__(self, oom: bool, code: int) -> None:
        self.oom, self.code = oom, code
        self.attrs: dict[str, Any] = {"State": {"OOMKilled": False}}
        self.removed = False

    def wait(self, timeout: int) -> dict[str, int]:
        return {"StatusCode": self.code}

    def logs(self, tail: int) -> bytes:
        return b"zap log"

    def reload(self) -> None:
        if self.removed:
            raise _NotFound("gone")
        self.attrs = {"State": {"OOMKilled": self.oom, "ExitCode": self.code}}

    def kill(self) -> None:
        return

    def remove(self, force: bool = False) -> None:
        self.removed = True


class _Client:
    def __init__(self, container: _Container) -> None:
        self.container = container
        self.run_kwargs: dict[str, Any] = {}
        self.containers = self

    def get(self, name: str) -> None:
        raise _NotFound(name)

    def run(self, image: str, **kwargs: Any) -> _Container:
        self.run_kwargs = {"image": image, **kwargs}
        return self.container


def _control(monkeypatch: pytest.MonkeyPatch, **env: str) -> Any:
    """Load control.py with a fake `docker` module (the SDK lives only in zap-control's image)."""
    errors = types.ModuleType("docker.errors")
    errors.APIError = _APIError  # type: ignore[attr-defined]
    errors.ImageNotFound = _APIError  # type: ignore[attr-defined]
    errors.NotFound = _NotFound  # type: ignore[attr-defined]
    docker = types.ModuleType("docker")
    docker.errors = errors  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "docker", docker)
    monkeypatch.setitem(sys.modules, "docker.errors", errors)
    for key in ("ZAP_XMX", "ZAP_MEM_LIMIT"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    path = Path(__file__).parent.parent / "infra" / "zap-control" / "control.py"
    spec = importlib.util.spec_from_file_location("zap_control", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(mod: Any, oom: bool, code: int) -> tuple[dict[str, object], _Client]:
    fake = _Client(_Container(oom, code))
    mod.docker.from_env = lambda: fake
    return mod._run_plan("/zap/wrk/plan-1.yaml", 600), fake


def test_heap_stays_1g_with_room_for_the_jvm(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _control(monkeypatch)
    out, fake = _run(mod, oom=False, code=0)
    assert fake.run_kwargs["environment"] == {"JAVA_OPTS": "-Xmx1g"}
    assert fake.run_kwargs["mem_limit"] == "2048m"
    assert out == {"exit": 0, "log": "zap log", "oom_killed": False, "mem_limit_mb": 2048}
    assert fake.container.removed


def test_zap_starts_without_calling_home(monkeypatch: pytest.MonkeyPatch) -> None:
    # Without -silent ZAP's update check hit cfu.zaproxy.org 20+ times per scan (all blocked by
    # the guard proxy, filling the scan's blocked list). -notel turns telemetry off too.
    _, fake = _run(_control(monkeypatch), oom=False, code=0)
    command = fake.run_kwargs["command"]
    assert command[:2] == ["zap.sh", "-cmd"]
    assert command[-2:] == ["-autorun", "/zap/wrk/plan-1.yaml"]
    assert "-silent" in command and "-notel" in command


def test_blocked_urls_are_listed_once_with_a_count() -> None:
    from worker.jobs.guard_proxy import HostGuard

    guard = HostGuard([443], only_hosts={"93.184.215.14"})
    for _ in range(22):
        assert not guard.allows("https://cfu.zaproxy.org:443/")
    assert not guard.allows("http://1.1.1.1/")
    assert guard.blocked_counts() == [
        {"url": "https://cfu.zaproxy.org:443/", "count": 22},
        {"url": "http://1.1.1.1/", "count": 1},
    ]
    assert guard.blocked_counts(limit=1) == [{"url": "https://cfu.zaproxy.org:443/", "count": 22}]


def test_memory_cap_follows_env(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _control(monkeypatch, ZAP_XMX="768m").mem_limit_mb() == 768 + 1024
    assert _control(monkeypatch, ZAP_MEM_LIMIT="2.5g").mem_limit_mb() == 2560
    mod = _control(monkeypatch, ZAP_MEM_LIMIT="3221225472")  # plain bytes
    assert mod.mem_limit_mb() == 3072


def test_out_of_memory_is_read_before_the_container_goes(monkeypatch: pytest.MonkeyPatch) -> None:
    out, fake = _run(_control(monkeypatch), oom=True, code=137)
    assert out["exit"] == 137 and out["oom_killed"] is True
    assert fake.container.removed  # still cleaned up


def _zap_job(db: Session, fake_zap: dict[str, Any], app: FakeSite, result: dict[str, Any]) -> Job:
    c = client()
    setup_admin(c)
    app_id = c.post("/api/apps", json={"url": app.url}).json()["id"]
    fake_zap["base"] = app.url
    fake_zap["runs"] = [({"10038": "CSP"}, {})] * 3  # one per attempt
    fake_zap["result"] = result
    c.post("/api/scans", json={"app_id": app_id, "kinds": ["zap_baseline"]})
    run_one(db)
    db.expire_all()
    return db.query(Job).filter_by(kind="zap_baseline").one()


def test_worker_says_zap_ran_out_of_memory(
    db: Session,
    fake_zap: dict[str, Any],
    bad_app: FakeSite,
) -> None:
    job = _zap_job(
        db, fake_zap, bad_app, {"exit": 137, "log": "", "oom_killed": True, "mem_limit_mb": 2048}
    )
    assert job.last_error is not None
    assert "ZAP ran out of memory (limit 2 GB)" in job.last_error


def test_worker_tells_a_kill_from_a_missing_report(
    db: Session,
    fake_zap: dict[str, Any],
    bad_app: FakeSite,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from worker.jobs import zap

    real = zap.run_zap_plan

    def no_report(plan_path: str, timeout: int) -> dict[str, object]:
        real(plan_path, timeout)
        for report in Path(fake_zap["work"]).glob("report-*.json"):
            report.unlink()
        return dict(fake_zap["result"])

    monkeypatch.setattr(zap, "run_zap_plan", no_report)
    job = _zap_job(db, fake_zap, bad_app, {"exit": 137, "log": "", "oom_killed": False})
    assert job.last_error is not None
    assert "killed (exit 137, likely out of memory)" in job.last_error
    assert "ran out of memory (limit" not in job.last_error


class _Running:
    def __init__(self, tags: list[str], repo_digests: list[str] | None = None) -> None:
        self.image = types.SimpleNamespace(tags=tags, attrs={"RepoDigests": repo_digests or []})
        self.killed = False

    def kill(self) -> None:
        self.killed = True


class _Lookup:
    """containers.get for _stop: only the name it is asked for, and what runs under it."""

    def __init__(self, running: dict[str, _Running]) -> None:
        self.running = running
        self.asked: list[str] = []
        self.containers = self

    def get(self, name: str) -> _Running:
        self.asked.append(name)
        if name not in self.running:
            raise _NotFound(name)
        return self.running[name]


def test_stop_kills_only_the_fixed_zap_container(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _control(monkeypatch)
    zap = _Running([mod.IMAGE])
    fake = _Lookup({"secflash-zap": zap})
    mod.docker.from_env = lambda: fake
    assert mod._stop() == {"stopped": True} and zap.killed
    assert fake.asked == ["secflash-zap"]
    # Something else wearing the name (another image) is left alone.
    other = _Running(["postgres:16"])
    mod.docker.from_env = lambda: _Lookup({"secflash-zap": other})
    assert mod._stop()["stopped"] is False and not other.killed
    mod.docker.from_env = lambda: _Lookup({})
    assert mod._stop() == {"stopped": False}  # nothing running


def test_stop_needs_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _control(monkeypatch)
    mod.TOKEN = "secret-token"
    zap = _Running([mod.IMAGE])
    mod.docker.from_env = lambda: _Lookup({"secflash-zap": zap})
    server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/stop"

    def post(token: str) -> tuple[int, dict[str, Any]]:
        req = urllib.request.Request(  # noqa: S310  # a local test server
            url, data=b"{}", method="POST", headers={"Authorization": f"Bearer {token}"}
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    try:
        assert post("wrong")[0] == 401 and not zap.killed
        assert post("secret-token") == (200, {"stopped": True}) and zap.killed
    finally:
        server.shutdown()


def test_stop_knows_the_digest_pinned_image_without_a_tag(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pulled by digest, the ZAP image can have no tag: its repo digest identifies it instead."""
    mod = _control(monkeypatch)
    assert "@sha256:" in mod.IMAGE  # docker-compose.yml and the default pin the image by digest
    digest = mod.IMAGE.split("@", 1)[1]
    zap = _Running([], [f"zaproxy/zap-stable@{digest}"])
    mod.docker.from_env = lambda: _Lookup({"secflash-zap": zap})
    assert mod._stop() == {"stopped": True} and zap.killed
    # Same name, another image's digest: left alone.
    other = _Running([], ["zaproxy/zap-stable@sha256:" + "0" * 64])
    mod.docker.from_env = lambda: _Lookup({"secflash-zap": other})
    assert mod._stop()["stopped"] is False and not other.killed


def test_compose_install_and_control_pin_the_same_zap_image() -> None:
    root = Path(__file__).resolve().parent.parent
    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    pinned = next(
        line.split(":", 1)[1].strip()
        for line in compose.splitlines()
        if line.strip().startswith("ZAP_IMAGE:")
    )
    assert "@sha256:" in pinned
    assert pinned in (root / "install.sh").read_text(encoding="utf-8")
    assert pinned in (root / "infra" / "zap-control" / "control.py").read_text(encoding="utf-8")
