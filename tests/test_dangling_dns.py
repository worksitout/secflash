"""Unit tests for the dangling-CNAME check (SF-SEC-309): mocked DNS answers only, no network and no
database. Covers the CNAME walk, NXDOMAIN vs SERVFAIL/timeout, the caps, keep_open and how
attack_surface saves it.
Uses: worker.jobs.dangling_dns, worker.jobs.attack_surface, core.codes. Used by: pytest.
"""

from types import SimpleNamespace
from typing import Any

import dns.exception
import dns.rdata
import dns.resolver
import pytest

from app.services.domain_names import Seen
from core.codes import resolve
from core.findings import Severity
from worker.jobs import attack_surface as surface
from worker.jobs import dangling_dns as dd

# name -> what its CNAME lookup says
ZONE: dict[str, dd.Step] = {
    "shop.example": ("end", ""),
    "www.shop.example": ("cname", "shop.example"),  # fine CNAME
    "old.shop.example": ("cname", "old-shop.host.example"),
    "old-shop.host.example": ("nxdomain", ""),  # dangling
    "gone.shop.example": ("nxdomain", ""),  # the host itself doesn't exist: nothing to remove
    "flaky.shop.example": ("cname", "flaky.host.example"),
    "flaky.host.example": ("unknown", "SERVFAIL"),
    "slow.shop.example": ("unknown", "timeout"),
}


def fake_lookup(name: str) -> dd.Step:
    return ZONE.get(name, ("end", ""))


def test_follow_states() -> None:
    assert dd.follow("www.shop.example", fake_lookup).state == "ok"
    c = dd.follow("old.shop.example", fake_lookup)
    assert c.state == "dangling"
    assert c.chain == ["old.shop.example", "old-shop.host.example"]
    assert dd.follow("gone.shop.example", fake_lookup).state == "ok"
    flaky = dd.follow("flaky.shop.example", fake_lookup)
    assert (flaky.state, flaky.reason) == ("unknown", "SERVFAIL")


def test_follow_stops_on_loops_and_long_chains() -> None:
    def loop(name: str) -> dd.Step:
        return ("cname", "b.example" if name == "a.example" else "a.example")

    assert dd.follow("a.example", loop).state == "ok"

    def endless(name: str) -> dd.Step:
        return ("cname", "x" + name)

    assert dd.follow("a.example", endless).state == "unknown"


def test_check_hosts_finding_and_keep_open() -> None:
    hosts = ["shop.example", "www.shop.example", "old.shop.example", "gone.shop.example"]
    hosts += ["flaky.shop.example", "slow.shop.example"]
    out = dd.check_hosts(hosts, lookup=fake_lookup)

    assert [f.location for f in out.findings] == ["old.shop.example"]
    f = out.findings[0]
    assert f.check_id == dd.CHECK_ID
    assert f.severity == Severity.medium
    assert f.evidence["cname_chain"] == ["old.shop.example", "old-shop.host.example"]
    assert f.evidence["answer"] == "target does not exist (NXDOMAIN)"
    assert sorted(out.unchecked) == ["flaky.shop.example", "slow.shop.example"]
    assert out.meta() == {"checked": 4, "unchecked": 2, "dangling": 1}

    # A failed lookup keeps that host's older finding open; a host that answered can close.
    keep = out.keep_open()
    assert keep is not None
    assert keep(SimpleNamespace(check_id=dd.CHECK_ID, location="flaky.shop.example"))
    assert not keep(SimpleNamespace(check_id=dd.CHECK_ID, location="www.shop.example"))
    assert not keep(SimpleNamespace(check_id="surface.nonprod", location="flaky.shop.example"))


def test_clean_run_can_close_old_findings() -> None:
    out = dd.check_hosts(["shop.example", "www.shop.example"], lookup=fake_lookup)
    assert out.findings == [] and out.unchecked == []
    keep = out.keep_open()
    # Hosts that answered close their old finding; a host not in this run's list (crt.sh
    # failed, over the cap) was never looked at, so its finding stays open.
    assert not keep(SimpleNamespace(check_id=dd.CHECK_ID, location="www.shop.example"))
    assert keep(SimpleNamespace(check_id=dd.CHECK_ID, location="gone-from-list.shop.example"))


def test_cap_dedupes_and_counts_the_rest_as_unchecked() -> None:
    hosts = [f"h{i}.shop.example" for i in range(dd.MAX_HOSTS + 5)] + ["H0.shop.example."]
    out = dd.check_hosts(hosts, lookup=fake_lookup)
    assert len(out.checked) == dd.MAX_HOSTS
    assert len(out.unchecked) == 5


def test_lookup_maps_dns_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_resolve(self: Any, name: str, rtype: str, search: bool = False) -> list[Any]:
        assert rtype == "CNAME" and search is False
        if name == "www.shop.example":
            return [dns.rdata.from_text("IN", "CNAME", "Shop.Example.")]
        if name == "old-shop.host.example":
            raise dns.resolver.NXDOMAIN
        if name == "shop.example":
            raise dns.resolver.NoAnswer
        if name == "flaky.host.example":
            raise dns.resolver.NoNameservers
        raise dns.exception.Timeout

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", fake_resolve)
    look = dd.make_lookup()
    assert look("www.shop.example") == ("cname", "shop.example")
    assert look("old-shop.host.example") == ("nxdomain", "")
    assert look("shop.example") == ("end", "")
    assert look("flaky.host.example") == ("unknown", "SERVFAIL")
    assert look("slow.shop.example") == ("unknown", "timeout")


def test_code_and_passed_text() -> None:
    code = resolve(dd.CHECK_ID, "security")
    assert code is not None and code.code == "SF-SEC-309"
    assert code.passed == "No subdomain points at a name that doesn't exist"
    assert code.sources == ("attack_surface",)


def _run_surface(monkeypatch: pytest.MonkeyPatch, zone: dict[str, dd.Step]) -> dict[str, Any]:
    """Run attack_surface with every outside call faked; return what it saved."""
    monkeypatch.setattr(surface, "check_url_resolved", lambda *a, **k: None)
    monkeypatch.setattr(
        surface,
        "fetch_certs",
        lambda _d: [Seen(h, "certificate") for h in ["old.shop.example", "www.shop.example"]],
    )
    # No database here: the name list and your servers' addresses are left out.
    monkeypatch.setattr(surface, "note_names", lambda *_a, **_k: [])
    monkeypatch.setattr(surface, "your_addresses", lambda _db: {})
    monkeypatch.setattr(surface.shutil, "which", lambda name: None)
    monkeypatch.setattr(surface, "_resolve_global", lambda h: None)
    monkeypatch.setattr(dd, "make_lookup", lambda: lambda n: zone.get(n, ("end", "")))
    saved: dict[str, Any] = {}

    def fake_save(ctx: Any, source: str, findings: list[Any], data: Any, **kw: Any) -> None:
        saved.update(source=source, findings=findings, data=data, **kw)

    monkeypatch.setattr(surface, "save", fake_save)
    app = SimpleNamespace(url="https://shop.example", host="shop.example", allowed_ports=[443])
    surface.run_attack_surface(SimpleNamespace(app=app, db=None))  # type: ignore[arg-type]
    return saved


def test_attack_surface_saves_dangling_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    saved = _run_surface(monkeypatch, ZONE)
    dangling = [f for f in saved["findings"] if f.check_id == dd.CHECK_ID]
    assert [f.location for f in dangling] == ["old.shop.example"]
    assert saved["data"]["dns"] == {"checked": 3, "unchecked": 0, "dangling": 1}
    keep = saved["keep_open"]
    assert not keep(SimpleNamespace(check_id=dd.CHECK_ID, location="old.shop.example"))
    assert keep(SimpleNamespace(check_id=dd.CHECK_ID, location="not-listed.shop.example"))


def test_attack_surface_keeps_open_when_a_lookup_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = {**ZONE, "old.shop.example": ("unknown", "timeout")}
    saved = _run_surface(monkeypatch, zone)
    assert not [f for f in saved["findings"] if f.check_id == dd.CHECK_ID]
    assert saved["data"]["dns"]["unchecked"] == 1
    keep = saved["keep_open"]
    assert keep is not None
    assert keep(SimpleNamespace(check_id=dd.CHECK_ID, location="old.shop.example"))
