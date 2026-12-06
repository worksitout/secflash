"""Unit tests for the look-alike domain check: parser, fuzzer choice, time budget, partial runs.

dnstwist is replaced by a small fake module and DNS by a fake lookup (no network, no DB).
Uses: worker.jobs.lookalike. Used by: pytest.
"""

import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any

import dns.exception
import dns.resolver
import pytest

from core.findings import Severity
from worker.jobs import lookalike as lk
from worker.jobs.base import JobSkipped
from worker.jobs.lookalike import FUZZERS, Records, parse_dnstwist, scan_permutations

SAMPLE = [
    {"fuzzer": "*original", "domain": "shop.example", "dns_a": ["1.1.1.1"]},
    {
        "fuzzer": "addition",
        "domain": "shops.example",
        "dns_a": ["2.2.2.2"],
        "dns_mx": ["mail.shops.example"],
    },
    {"fuzzer": "homoglyph", "domain": "sh0p.example", "dns_a": ["3.3.3.3"]},
]


def test_parse_summarises_registered_lookalikes_into_one_finding() -> None:
    findings = parse_dnstwist(SAMPLE, "shop.example")
    assert len(findings) == 1  # one summary, not one-per-domain
    f = findings[0]
    assert f.severity is Severity.medium
    assert f.check_id == "lookalike.registered"
    assert f.evidence["count"] == 2  # original excluded
    assert f.evidence["with_mail"] == 1  # only shops.example has an MX
    assert set(f.evidence["domains"]) == {"shops.example", "sh0p.example"}
    # mail-capable domain is listed first
    assert f.evidence["domains"][0] == "shops.example"
    assert "partial" not in f.evidence


def test_parse_empty_and_bad_rows_report_ok() -> None:
    for rows in ([], None, "not a list", [{"domain": "x.example", "fuzzer": "addition"}]):
        findings = parse_dnstwist(rows, "shop.example")
        assert len(findings) == 1
        assert findings[0].severity is Severity.ok
        assert findings[0].check_id == "lookalike.none"


def test_servfail_mx_is_not_a_mail_server() -> None:
    rows = [{"fuzzer": "addition", "domain": "shops.example", "dns_ns": ["!ServFail"],
             "dns_mx": ["!ServFail"]}]  # fmt: skip
    assert parse_dnstwist(rows, "shop.example")[0].evidence["with_mail"] == 0


def test_partial_run_is_noted_in_summary_and_evidence() -> None:
    f = parse_dnstwist(SAMPLE, "shop.example", checked=40, total=400)[0]
    assert f.evidence["partial"] is True
    assert (f.evidence["checked"], f.evidence["total"]) == (40, 400)
    assert "checked 40 of 400" in f.summary
    # Same check id and location as a full run, so the issue isn't reopened as new.
    full = parse_dnstwist(SAMPLE, "shop.example")[0]
    assert f.fingerprint(1) == full.fingerprint(1)


# --- a fake dnstwist module and fake DNS -------------------------------------------------


class _Perm(dict[str, Any]):
    def __hash__(self) -> int:  # type: ignore[override]
        return hash(self["domain"])


def _fake_dnstwist() -> ModuleType:
    """Fuzzer makes permutations from its _<name> methods, like the real one."""
    mod = ModuleType("dnstwist")

    class Fuzzer:
        glyphs_ascii = {"o": ("0",), "l": ("1", "i")}
        glyphs_unicode = {"o": ("ö",)}
        glyphs_idn_by_tld: dict[str, dict[str, tuple[str, ...]]] = {"example": {}}

        def __init__(self, domain: str) -> None:
            self.domain, self.tld = domain.split(".", 1)
            self.domains: set[_Perm] = set()

        def _homoglyph(self) -> set[str]:  # the two-swap original
            return {"sh00p"}

        def _addition(self) -> set[str]:
            return {self.domain + c for c in "abcdefghij"}

        def _vowel_swap(self) -> set[str]:
            return {self.domain, "shap"}  # the real one can hand back the original too

        def _bitsquatting(self) -> set[str]:
            return {"bit" + self.domain}

        def generate(self, fuzzers: list[str]) -> None:
            for name in fuzzers:
                fn = getattr(self, "_" + name.replace("-", "_"), None)
                for d in fn() if fn else ():
                    self.domains.add(_Perm(fuzzer=name, domain=f"{d}.{self.tld}"))

    mod.Fuzzer = Fuzzer  # type: ignore[attr-defined]
    return mod


def _fake_lookup(
    registered: set[str], delay: float = 0.0, flaky: set[str] | None = None
) -> tuple[Any, list[str]]:
    """Registered names get an A record, others NXDOMAIN ({}); `flaky` names time out (None)
    the first time they're asked. Returns the lookup and the list of names asked, in order."""
    asked: list[str] = []
    lock = threading.Lock()
    failed_once: set[str] = set()

    def lookup(name: str) -> Records | None:
        with lock:
            asked.append(name)
            first = name not in failed_once
            failed_once.add(name)
        time.sleep(delay)
        if flaky and name in flaky and first:
            return None
        return {"dns_a": ["192.0.2.1"]} if name in registered else {}

    return lookup, asked


def test_homoglyph_is_one_swap_and_noisy_fuzzers_are_left_out() -> None:
    names = lk.permutations("shop.example", _fake_dnstwist())
    assert "sh0p.example" in names  # one swapped character
    assert "sh00p.example" not in names  # dnstwist's own two-swap variant isn't used
    assert "bitshop.example" not in names  # bitsquatting isn't asked for
    assert "shop.example" not in names  # the original is never looked up
    assert "subdomain" not in FUZZERS and "bitsquatting" not in FUZZERS


def test_full_run_checks_everything() -> None:
    lookup, _ = _fake_lookup({"shopa.example", "sh0p.example"})
    res = scan_permutations("shop.example", dt=_fake_dnstwist(), lookup=lookup, budget=10)
    assert not res.partial
    assert res.checked == res.total > 0
    assert {r["domain"] for r in res.rows} == {"shopa.example", "sh0p.example"}
    assert {r["fuzzer"] for r in res.rows} == {"addition", "homoglyph"}


def test_unanswered_names_get_a_second_pass() -> None:
    lookup, asked = _fake_lookup({"shopb.example"}, flaky={"shopb.example", "shopc.example"})
    res = scan_permutations("shop.example", dt=_fake_dnstwist(), lookup=lookup, budget=10)
    assert not res.partial  # both answered on the retry
    assert asked.count("shopb.example") == 2
    assert [r["domain"] for r in res.rows] == ["shopb.example"]


def test_time_budget_keeps_what_was_found() -> None:
    # 1 lookup at a time, 0.2 s each, 0.5 s budget: only the first few names get checked.
    everything = {f"shop{c}.example" for c in "abcdefghij"} | {"sh0p.example", "shap.example"}
    lookup, _ = _fake_lookup(everything, delay=0.2)
    started = time.monotonic()
    res = scan_permutations(
        "shop.example", dt=_fake_dnstwist(), lookup=lookup, budget=0.5, threads=1, retry_threads=1
    )
    assert time.monotonic() - started < 2  # stops at the budget, doesn't wait for the rest
    assert res.partial
    assert 0 < res.checked < res.total
    assert len(res.rows) == res.checked  # every answered name is kept, not thrown away


def test_lookup_treats_timeouts_as_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    answers: dict[tuple[str, str], Any] = {
        ("gone.example", "NS"): dns.resolver.NXDOMAIN(),
        ("slow.example", "NS"): dns.exception.Timeout(),
        ("taken.example", "NS"): ["ns1.host.example."],
        ("taken.example", "A"): ["192.0.2.7"],
        ("taken.example", "AAAA"): dns.resolver.NoAnswer(),
        ("taken.example", "MX"): ["10 mx.host.example."],
        ("broken.example", "NS"): dns.resolver.NoNameservers(),
    }

    class FakeResolver:
        def __init__(self, configure: bool = True) -> None:
            self.configure = configure

        def resolve(self, name: str, rtype: str, search: bool = True) -> list[str]:
            a = answers.get((name, rtype), dns.resolver.NoAnswer())
            if isinstance(a, Exception):
                raise a
            return a

    monkeypatch.setattr(lk.dns.resolver, "Resolver", FakeResolver)
    lookup = lk.make_lookup(["192.0.2.53"])
    assert lookup("gone.example") == {}
    assert lookup("slow.example") is None
    assert lookup("taken.example") == {
        "dns_ns": ["ns1.host.example"],
        "dns_a": ["192.0.2.7"],
        "dns_mx": ["mx.host.example"],
    }
    assert lookup("broken.example") == {"dns_ns": ["!ServFail"]}


def _saving(monkeypatch: pytest.MonkeyPatch, result: lk.ScanResult) -> dict[str, Any]:
    monkeypatch.setattr(lk, "_load_dnstwist", _fake_dnstwist)
    monkeypatch.setattr(lk, "make_lookup", lambda _s: None)
    monkeypatch.setattr(lk, "scan_permutations", lambda *_a, **_k: result)
    saved: dict[str, Any] = {}

    def fake_save(_ctx: Any, source: str, findings: Any, data: Any, **kw: Any) -> None:
        saved.update(source=source, findings=findings, data=data, **kw)

    monkeypatch.setattr(lk, "save", fake_save)
    return saved


def _ctx() -> Any:
    return SimpleNamespace(app=SimpleNamespace(host="shop.example"))


def test_run_saves_partial_result_and_keeps_open_issues(monkeypatch: pytest.MonkeyPatch) -> None:
    row = {"fuzzer": "addition", "domain": "shopa.example", "dns_a": ["192.0.2.1"]}
    saved = _saving(monkeypatch, lk.ScanResult(rows=[row], checked=3, total=12))
    lk.run_lookalike(_ctx())
    assert saved["data"]["partial"] is True
    assert (saved["data"]["checked"], saved["data"]["total"]) == (3, 12)
    assert saved["data"]["lookalikes"] == 1
    assert saved["findings"][0].evidence["partial"] is True
    # A partial run never closes an open look-alike issue.
    assert saved["keep_open"] is not None and saved["keep_open"](object())


def test_full_run_can_close_issues(monkeypatch: pytest.MonkeyPatch) -> None:
    saved = _saving(monkeypatch, lk.ScanResult(rows=[], checked=12, total=12))
    lk.run_lookalike(_ctx())
    assert saved["data"]["partial"] is False
    assert saved["keep_open"] is None
    assert saved["findings"][0].check_id == "lookalike.none"


def test_nothing_answered_is_an_error_not_none_found(monkeypatch: pytest.MonkeyPatch) -> None:
    _saving(monkeypatch, lk.ScanResult(rows=[], checked=0, total=50))
    with pytest.raises(RuntimeError, match="no DNS answers"):
        lk.run_lookalike(_ctx())


def test_missing_dnstwist_skips(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lk, "_load_dnstwist", lambda: None)
    with pytest.raises(JobSkipped):
        lk.run_lookalike(_ctx())


def test_nameservers_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        lk, "get_settings", lambda: SimpleNamespace(lookalike_nameservers=" 1.1.1.1, 9.9.9.9 ")
    )
    assert lk.nameservers() == ["1.1.1.1", "9.9.9.9"]
    monkeypatch.setattr(lk, "get_settings", lambda: SimpleNamespace(lookalike_nameservers="system"))
    assert lk.nameservers() == []
