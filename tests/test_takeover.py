"""Tests for the subdomain takeover check (SF-SEC-308): Nuclei's takeover tag on the subdomains the
attack surface check found. Faked Nuclei output for the rules (the guard, the cap, what closes an
older finding), a real Nuclei run on the fake test site where the binary is installed (CI).
Uses: worker.jobs.takeover, worker.jobs.attack_surface, worker.jobs.security.nuclei, core.codes,
tests.site. Used by: pytest.
"""

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.domain_names import Seen
from core.codes import resolve
from core.config import get_settings
from core.findings import Severity
from core.targets import TargetBlocked, TargetUnresolvable
from tests.site.server import FakeSite
from worker.jobs import attack_surface as surface
from worker.jobs import dangling_dns as dd
from worker.jobs import takeover as to
from worker.jobs.security import nuclei

TEMPLATES = str(Path(__file__).parent / "nuclei-templates")


def _line(host: str, template: str = "github-takeover", severity: str = "high") -> str:
    return json.dumps(
        {
            "template-id": template,
            "matched-at": f"https://{host}/",
            "info": {"name": "GitHub Pages", "severity": severity, "tags": ["takeover"]},
        }
    )


def test_the_tag_is_on_the_allowed_list() -> None:
    allowed = nuclei.read_tags("allowed-tags.txt").split(",")
    assert nuclei.TAKEOVER_TAG in allowed  # rule 15: nothing outside this file runs by itself


def test_command_runs_only_takeover_with_every_exposed_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("SECFLASH_DEV_ALLOW_LOCAL", raising=False)
    get_settings.cache_clear()
    cmd = nuclei.takeover_command("/tmp/hosts.txt", "/t", "/o")
    assert cmd[:3] == ["nuclei", "-l", "/tmp/hosts.txt"]
    assert cmd[cmd.index("-tags") + 1] == "takeover"
    excluded = cmd[cmd.index("-etags") + 1].split(",")
    assert {"intrusive", "dos", "cve", "oast"} <= set(excluded)
    assert "detect-dangling-cname" in cmd[cmd.index("-eid") + 1]  # our own SF-SEC-309 says this
    for flag in ("-lna", "-ni", "-fhr", "-duc", "-or", "-ot"):
        assert flag in cmd
    assert cmd[cmd.index("-rl") + 1] == "10"
    assert "-H" not in cmd  # the app's custom header never goes to another host


def test_pick_hosts_leaves_out_the_app_and_caps_with_live_ones_first() -> None:
    hosts = [f"h{i:03}.shop.example" for i in range(250)] + ["shop.example", "zz.shop.example"]
    todo, over = to.pick_hosts(hosts, "Shop.Example", [{"host": "zz.shop.example"}])
    assert len(todo) == to.MAX_HOSTS == 200 and len(over) == 51
    assert todo[0] == "zz.shop.example"
    assert "shop.example" not in todo and "shop.example" not in over


def test_guard_drops_blocked_hosts_and_only_trusts_real_dns_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def guard(url: str, ports: Any = ()) -> list[str]:
        if "private" in url:
            raise TargetBlocked("address 10.0.0.5 is not a public address")
        if "gone" in url or "flaky" in url:
            raise TargetUnresolvable("cannot resolve")
        return ["203.0.113.5"]

    monkeypatch.setattr(to, "check_url_resolved", guard)
    hosts = ["a.shop.example", "private.shop.example", "gone.shop.example", "flaky.shop.example"]
    ok, gone, blocked = to.guard_hosts(hosts, [], {"gone.shop.example"})
    assert ok == ["a.shop.example"]
    assert blocked == ["private.shop.example"]
    assert gone == {"gone.shop.example"}  # flaky's lookup failed: that proves nothing


def test_findings_are_one_per_host_and_only_hosts_we_asked_about() -> None:
    lines = [
        _line("old.shop.example", "github-takeover", "medium"),
        _line("old.shop.example", "heroku-takeover", "high"),
        _line("evil.example"),  # not on the list
        "not json",
    ]
    (f,) = to.to_findings(lines, ["old.shop.example"])
    assert f.check_id == to.CHECK_ID and f.location == "old.shop.example"
    assert f.severity == Severity.critical  # the highest template wins
    assert f.evidence["templates"] == ["github-takeover", "heroku-takeover"]
    bare = json.dumps({"template-id": "azure", "matched-at": "old.shop.example", "info": {}})
    assert [x.location for x in to.to_findings([bare], ["old.shop.example"])] == [
        "old.shop.example"
    ]


def test_code() -> None:
    code = resolve(to.CHECK_ID, "security")
    assert code.code == "SF-SEC-308" and code.sources == ("attack_surface",)
    assert code.preset is not None and code.preset.steps
    assert code.passed == ""  # only a finished Nuclei run may say so, as a passed result


class FakeNuclei:
    """Stands in for subprocess.run: records the host list and writes the given lines."""

    def __init__(self, lines: list[str], timeout: bool = False) -> None:
        self.lines, self.timeout = lines, timeout
        self.hosts: list[str] = []
        self.calls: list[list[str]] = []
        self.env: dict[str, str] | None = None

    def __call__(self, cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(cmd)
        self.env = kw.get("env")
        self.hosts = Path(cmd[cmd.index("-l") + 1]).read_text(encoding="utf-8").split()
        Path(cmd[cmd.index("-o") + 1]).write_text("\n".join(self.lines), encoding="utf-8")
        if self.timeout:
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout", 0))
        return subprocess.CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", str(tmp_path))
    get_settings.cache_clear()
    monkeypatch.setattr(
        nuclei.shutil, "which", lambda name: "/usr/bin/nuclei" if name == "nuclei" else None
    )


def _run(monkeypatch: pytest.MonkeyPatch, fake: FakeNuclei, hosts: list[str]) -> to.TakeoverResult:
    monkeypatch.setattr(to, "check_url_resolved", lambda *a, **k: ["203.0.113.5"])
    monkeypatch.setattr(nuclei.subprocess, "run", fake)
    return to.check_takeover(hosts, "shop.example", [], [], set())


def test_a_finished_run_vouches_for_its_hosts(
    monkeypatch: pytest.MonkeyPatch, installed: None
) -> None:
    fake = FakeNuclei([_line("old.shop.example")])
    res = _run(monkeypatch, fake, ["old.shop.example", "ok.shop.example", "shop.example"])
    assert sorted(fake.hosts) == ["ok.shop.example", "old.shop.example"]  # never the app's own
    assert [f.location for f in res.findings] == ["old.shop.example"]
    assert res.checked == {"old.shop.example", "ok.shop.example"}
    assert res.state == "ran" and res.meta()["found"] == 1
    keep = res.keep_open()
    assert not keep(SimpleNamespace(check_id=to.CHECK_ID, location="ok.shop.example"))
    assert keep(SimpleNamespace(check_id=to.CHECK_ID, location="other.shop.example"))
    assert not keep(SimpleNamespace(check_id="surface.nonprod", location="other.shop.example"))
    assert fake.env is not None and fake.env["GOMEMLIMIT"] == nuclei.MEMORY_LIMIT


def test_a_clean_run_passes(monkeypatch: pytest.MonkeyPatch, installed: None) -> None:
    res = _run(monkeypatch, FakeNuclei([]), ["ok.shop.example"])
    (f,) = res.findings
    assert f.severity == Severity.ok and f.check_id == to.CHECK_ID


def test_a_run_that_missed_hosts_passes_nothing(
    monkeypatch: pytest.MonkeyPatch, installed: None
) -> None:
    def guard(url: str, ports: Any = ()) -> list[str]:
        if "private" in url:
            raise TargetBlocked("not public")
        return ["203.0.113.5"]

    monkeypatch.setattr(to, "check_url_resolved", guard)
    monkeypatch.setattr(nuclei.subprocess, "run", FakeNuclei([]))
    res = to.check_takeover(
        ["ok.shop.example", "private.shop.example"], "shop.example", [], [], set()
    )
    assert res.state == "ran" and res.findings == [] and res.blocked == ["private.shop.example"]
    assert res.checked == {"ok.shop.example"}


def test_a_timed_out_run_keeps_what_it_found_and_closes_nothing(
    monkeypatch: pytest.MonkeyPatch, installed: None
) -> None:
    fake = FakeNuclei([_line("old.shop.example")], timeout=True)
    res = _run(monkeypatch, fake, ["old.shop.example"])
    assert res.state == "timed out" and res.checked == set()
    assert [f.location for f in res.findings] == ["old.shop.example"]
    assert res.keep_open()(SimpleNamespace(check_id=to.CHECK_ID, location="x.shop.example"))


def test_without_nuclei_nothing_is_looked_up_or_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(nuclei.shutil, "which", lambda name: None)
    monkeypatch.setattr(to, "guard_hosts", lambda *a: pytest.fail("no DNS without Nuclei"))
    res = to.check_takeover(["a.shop.example"], "shop.example", [], [], set())
    assert res.state == "not installed" and res.findings == []
    assert res.keep_open()(SimpleNamespace(check_id=to.CHECK_ID, location="a.shop.example"))


def test_only_the_app_host_means_nothing_to_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(to, "execute", lambda *a, **k: pytest.fail("nothing to scan"))
    res = to.check_takeover(["shop.example"], "shop.example", [], [], set())
    assert res.state == "no subdomains" and res.findings == []


def test_attack_surface_saves_it_with_both_keep_open_rules(
    monkeypatch: pytest.MonkeyPatch, installed: None
) -> None:
    fake = FakeNuclei([_line("old.shop.example")])
    monkeypatch.setattr(to, "check_url_resolved", lambda *a, **k: ["203.0.113.5"])
    monkeypatch.setattr(nuclei.subprocess, "run", fake)
    monkeypatch.setattr(surface, "check_url_resolved", lambda *a, **k: None)
    monkeypatch.setattr(
        surface, "fetch_certs", lambda _d: [Seen(h, "certificate") for h in ["old.shop.example"]]
    )
    # No database here: the name list and your servers' addresses are left out.
    monkeypatch.setattr(surface, "note_names", lambda *_a, **_k: [])
    monkeypatch.setattr(surface, "your_addresses", lambda _db: {})
    monkeypatch.setattr(surface, "_resolve_global", lambda h: None)
    monkeypatch.setattr(dd, "make_lookup", lambda: lambda n: ("end", ""))
    saved: dict[str, Any] = {}

    def fake_save(ctx: Any, source: str, findings: list[Any], data: Any, **kw: Any) -> None:
        saved.update(source=source, findings=findings, data=data, **kw)

    monkeypatch.setattr(surface, "save", fake_save)
    app = SimpleNamespace(url="https://shop.example", host="shop.example", allowed_ports=[])
    surface.run_attack_surface(SimpleNamespace(app=app, db=None))  # type: ignore[arg-type]
    assert [f.location for f in saved["findings"] if f.check_id == to.CHECK_ID] == [
        "old.shop.example"
    ]
    assert saved["data"]["takeover"]["state"] == "ran"
    keep = saved["keep_open"]
    assert keep(SimpleNamespace(check_id=to.CHECK_ID, location="other.shop.example"))
    assert keep(SimpleNamespace(check_id=dd.CHECK_ID, location="other.shop.example"))
    assert not keep(SimpleNamespace(check_id=to.CHECK_ID, location="old.shop.example"))


@pytest.mark.skipif(shutil.which("nuclei") is None, reason="nuclei not installed")
def test_real_nuclei_on_the_test_site(
    allow_local: None, bad_app: FakeSite, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NUCLEI_TEMPLATES_DIR", TEMPLATES)
    get_settings.cache_clear()
    host = bad_app.url.removeprefix("http://")
    res = to.check_takeover([host], "shop.example", [], [], set())
    assert res.state == "ran"
    assert [f.location for f in res.findings] == [host]
