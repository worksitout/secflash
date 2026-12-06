"""Tests for what ranks package holes beside KEV and EPSS: CISA's Vulnrichment notes (asked per CVE,
kept a week, a missing note is "no note"), Metasploit's module list (cut down to CVE ids and module
names), and Go's call check from OSV-Scanner (a hole in a function your code never calls is one
step lower). Small hand-made records; no network.

Uses: worker.jobs.security (vulnrichment, metasploit, exploit_data), worker.jobs (code_deps,
code_deps_calls, code_reach, code_scan, js_checks), worker.maintenance, respx. Used by: pytest.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from core.findings import Severity
from worker.jobs import code_deps, code_deps_calls, code_reach, code_scan, js_checks
from worker.jobs.security import exploit_data, metasploit, vulnrichment
from worker.maintenance import refresh_exploit_data

NOW = datetime(2026, 11, 27, 12, tzinfo=UTC).timestamp()
WEEK = 7 * 24 * 3600
CVE = "CVE-2024-3094"


def record(cve: str, exploitation: str = "poc", impact: str = "total") -> bytes:
    """A CVE record in the shape the Vulnrichment repo keeps, with CISA's SSVC container."""
    options = [{"Exploitation": exploitation}, {"Automatable": "yes"}, {"Technical Impact": impact}]
    return json.dumps(
        {
            "cveMetadata": {"cveId": cve},
            "containers": {
                "cna": {},
                "adp": [
                    {"providerMetadata": {"shortName": "someone-else"}, "metrics": []},
                    {
                        "providerMetadata": {"shortName": "CISA-ADP"},
                        "metrics": [{"other": {"type": "ssvc", "content": {"options": options}}}],
                    },
                ],
            },
        }
    ).encode()


def test_where_a_cve_lives_and_what_is_read() -> None:
    assert vulnrichment.url_for("CVE-2024-3094").endswith("/2024/3xxx/CVE-2024-3094.json")
    assert vulnrichment.url_for("CVE-2023-44487").endswith("/2023/44xxx/CVE-2023-44487.json")
    assert vulnrichment.url_for("GHSA-xxxx") is None
    assert vulnrichment.parse(record(CVE)) == {"e": "poc", "a": "yes", "t": "total"}
    with pytest.raises(ValueError):
        vulnrichment.parse(b'{"not": "a record"}')


@respx.mock
def test_notes_are_asked_once_a_week_and_no_note_is_remembered() -> None:
    have = respx.get(vulnrichment.url_for(CVE)).mock(
        return_value=httpx.Response(200, content=record(CVE))
    )
    old = "CVE-2010-0001"
    gone = respx.get(vulnrichment.url_for(old)).mock(return_value=httpx.Response(404))
    assert vulnrichment.refresh({CVE, old, "GHSA-x"}, now=NOW) == 2
    assert vulnrichment.notes({CVE, old}) == {CVE: {"e": "poc", "a": "yes", "t": "total"}}
    # A day later nothing is asked again, the CVE without a note included.
    assert vulnrichment.refresh({CVE, old}, now=NOW + 24 * 3600) == 0
    assert have.call_count == 1 and gone.call_count == 1
    # A week on both are asked again; a failed answer keeps the old note.
    have.mock(return_value=httpx.Response(503))
    assert vulnrichment.refresh({CVE, old}, now=NOW + WEEK + 1) == 2
    assert vulnrichment.notes({CVE})[CVE]["e"] == "poc"


@respx.mock
def test_a_refresh_stops_at_its_limit() -> None:
    cves = [f"CVE-2024-{n:04d}" for n in range(1000, 1005)]
    for c in cves:
        respx.get(vulnrichment.url_for(c)).mock(return_value=httpx.Response(404))
    assert vulnrichment.refresh(cves, now=NOW, limit=3) == 3
    assert vulnrichment.refresh(cves, now=NOW, limit=3) == 2  # the rest, next time


def metadata(n_padding: int = 3) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "exploit_x": {
            "fullname": "exploit/linux/http/thing_rce",
            "type": "exploit",
            "references": ["CVE-2021-44228", "URL-https://example.org"],
        },
        "aux_admin": {
            "fullname": "auxiliary/admin/http/thing_reset",
            "type": "auxiliary",
            "references": ["CVE-2021-44228"],
        },
        "aux_scan": {
            "fullname": "auxiliary/scanner/http/thing_check",
            "type": "auxiliary",
            "references": ["CVE-2022-0001"],
        },
    }
    for i in range(n_padding):
        doc[f"payload_{i}"] = {"fullname": f"payload/x/{i}", "type": "payload", "references": []}
    return doc


def test_the_module_list_keeps_only_attack_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(metasploit, "MIN_MODULES", 3)
    out = json.loads(metasploit.reduce(json.dumps(metadata()).encode()))
    assert out["cves"] == {
        "CVE-2021-44228": ["auxiliary/admin/http/thing_reset", "exploit/linux/http/thing_rce"]
    }  # the scanner, which only checks for the hole, is left out
    with pytest.raises(ValueError):
        metasploit.reduce(b'{"a": 1}')


@respx.mock
def test_the_weekly_download_keeps_cve_ids_and_names_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(metasploit, "MIN_MODULES", 3)
    respx.get(exploit_data.KEV_URLS[0]).mock(return_value=httpx.Response(503))
    respx.get(exploit_data.KEV_URLS[1]).mock(return_value=httpx.Response(503))
    respx.get(exploit_data.EPSS_URL).mock(return_value=httpx.Response(503))
    raw = json.dumps(metadata()).encode()
    route = respx.get(metasploit.URL).mock(return_value=httpx.Response(200, content=raw))
    assert refresh_exploit_data(now=NOW) == ["metasploit"]
    kept = metasploit.path().read_text(encoding="utf-8")
    assert "thing_rce" in kept and "references" not in kept and len(kept) < len(raw)
    assert metasploit.modules({"CVE-2021-44228", "CVE-2000-0001"}) == {
        "CVE-2021-44228": ["auxiliary/admin/http/thing_reset", "exploit/linux/http/thing_rce"]
    }
    assert refresh_exploit_data(now=NOW + 3600) == [] and route.call_count == 1  # weekly


def install_notes(notes: dict[str, dict[str, str]], modules: dict[str, list[str]]) -> None:
    cache = vulnrichment.cache_path()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps({c: {**n, "at": NOW} for c, n in notes.items()}), "utf-8")
    metasploit.path().write_text(json.dumps({"modules": 9, "cves": modules}), "utf-8")


def test_attack_evidence_takes_the_strongest_note() -> None:
    install_notes(
        {"CVE-2024-0001": {"e": "poc", "a": "no"}, "CVE-2024-0002": {"e": "active", "t": "total"}},
        {"CVE-2024-0001": ["exploit/a"]},
    )
    data = exploit_data.load({"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}, now=NOW)
    ev = data.attack_evidence({"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"})
    assert ev == {
        "exploitation": "active",
        "exploitation_cve": "CVE-2024-0002",
        "technical_impact": "total",
        "metasploit": ["exploit/a"],
        "metasploit_cve": "CVE-2024-0001",
    }
    assert data.attack_evidence({"CVE-2024-0003"}) == {}


ROOT = "/repo"


def osv_report(name: str, eco: str, score: str, cve: str, **group: Any) -> dict[str, Any]:
    imports = [{"path": name, "symbols": ["Parse"]}]  # the broken function the advisory names
    vuln = {
        "id": "GHSA-1",
        "aliases": [cve],
        "summary": "A hole.",
        "affected": [{"ecosystem_specific": {"imports": imports}}],
    }
    return {
        "results": [
            {
                "source": {"path": f"{ROOT}/lockfile"},
                "packages": [
                    {
                        "package": {"name": name, "version": "1.0.0", "ecosystem": eco},
                        "vulnerabilities": [vuln],
                        "groups": [
                            {"ids": ["GHSA-1"], "aliases": [cve], "max_severity": score, **group}
                        ],
                    }
                ],
            }
        ]
    }


@pytest.fixture
def stated(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every package counts as one the repo states, none as its own."""
    monkeypatch.setattr(code_deps.code_deps_files, "own_packages", lambda *a: set())
    monkeypatch.setattr(code_deps.code_deps_files, "stated", lambda *a: True)


def holes(report: dict[str, Any], cves: set[str]) -> list[Any]:
    found = code_deps.osv_findings(report, "repo", ROOT, exploit_data.load(cves, now=NOW))
    return [f for f in found if f.check_id == "code.dependency"]


def test_cisa_attacks_raise_a_medium_hole_and_the_text_says_why(stated: None) -> None:
    install_notes({"CVE-2024-0002": {"e": "active", "a": "yes"}}, {})
    (row,) = holes(osv_report("lib", "PyPI", "5.0", "CVE-2024-0002"), {"CVE-2024-0002"})
    assert row.severity == Severity.critical and row.evidence["raised"]
    assert "CISA has seen CVE-2024-0002 used in attacks." in (row.summary or "")
    assert "The attack can run on its own" in (row.summary or "")


def test_a_metasploit_module_keeps_a_hole_critical_where_it_would_be_lowered(stated: None) -> None:
    install_notes({}, {"CVE-2024-0003": ["exploit/x"]})
    report = osv_report("lodash", "npm", "9.8", "CVE-2024-0003")
    (row,) = holes(report, {"CVE-2024-0003"})
    assert row.evidence["metasploit"] == ["exploit/x"]
    assert "ready-made module for CVE-2024-0003" in (row.summary or "")
    # The code never imports the package: without the module it would drop to medium.
    reach = code_reach.Reach()
    reach.files["js"] = 3
    (ranked,) = code_reach.rank([row], reach)
    assert ranked.severity == Severity.critical
    (plain,) = holes(osv_report("lodash", "npm", "9.8", "CVE-2024-0009"), {"CVE-2024-0009"})
    (lowered,) = code_reach.rank([plain], reach)
    assert lowered.severity == Severity.medium


def test_likely_attacked() -> None:
    assert code_deps.likely_attacked({"epss_percent": 12.0})
    assert code_deps.likely_attacked({"metasploit": ["exploit/x"]})
    assert code_deps.likely_attacked({"exploitation": "poc", "automatable": True})
    assert not code_deps.likely_attacked({"exploitation": "poc"})
    assert not code_deps.likely_attacked({"epss_percent": 1.0, "technical_impact": "total"})


def called(value: bool) -> dict[str, Any]:
    return {"experimental_analysis": {"GHSA-1": {"called": value, "unimportant": False}}}


def test_go_call_check_lowers_a_hole_your_code_never_calls(stated: None) -> None:
    text = "golang.org/x/text"
    (quiet,) = holes(osv_report(text, "Go", "7.5", "CVE-2022-0001", **called(False)), set())
    assert quiet.severity == Severity.medium
    assert quiet.evidence["call_check"] == "not_called"
    assert quiet.evidence["capped"] == code_deps_calls.CAPPED
    assert "no path from your code to the broken function" in (quiet.summary or "")
    (used,) = holes(osv_report(text, "Go", "7.5", "CVE-2022-0001", **called(True)), set())
    assert used.severity == Severity.critical and used.evidence["call_check"] == "called"
    (unknown,) = holes(osv_report(text, "Go", "7.5", "CVE-2022-0001"), set())
    assert unknown.severity == Severity.critical and "call_check" not in unknown.evidence


def test_go_call_check_never_lowers_a_hole_likely_to_be_attacked(stated: None) -> None:
    install_notes({}, {"CVE-2022-0002": ["exploit/go"]})
    report = osv_report("golang.org/x/net", "Go", "7.5", "CVE-2022-0002", **called(False))
    (row,) = holes(report, {"CVE-2022-0002"})
    assert row.severity == Severity.critical and row.evidence["call_check"] == "not_called"


def test_call_state() -> None:
    no, yes = called(False), called(True)
    assert code_deps_calls.call_state([{"ids": ["GHSA-1"], **no}]) == "not_called"
    assert (
        code_deps_calls.call_state([{"ids": ["GHSA-1"], **no}, {"ids": ["GHSA-1"], **yes}])
        == "called"
    )
    # One group without an answer: nothing can be said about the version.
    assert code_deps_calls.call_state([{"ids": ["GHSA-1"], **no}, {"ids": ["GHSA-2"]}]) == ""
    assert code_deps_calls.call_state([]) == ""


def _go(gid: str, value: bool | None, *more: str) -> dict[str, Any]:
    group: dict[str, Any] = {"ids": [gid, *more]}
    if value is not None:
        group["experimental_analysis"] = {gid: {"called": value, "unimportant": False}}
    return group


def _advisory(gid: str, symbols: list[str]) -> dict[str, Any]:
    imports = [{"path": "golang.org/x/crypto/ssh", "symbols": symbols}]
    return {"id": gid, "affected": [{"ecosystem_specific": {"imports": imports}}]}


def test_call_state_skips_advisories_govulncheck_cannot_know() -> None:
    vulns = [_advisory("GO-2023-2402", ["Client.Dial"]), _advisory("GHSA-3vp4", [])]
    # A GHSA-only advisory (not in Go's vulndb) has no answer; every GO- group said "not called".
    groups = [_go("GO-2023-2402", False, "GHSA-45x7"), _go("GHSA-3vp4", None)]
    assert code_deps_calls.call_state(groups, vulns) == "not_called"
    # A GO- group with no answer still keeps the package unknown.
    assert code_deps_calls.call_state([*groups, _go("GO-2024-1", None)], vulns) == ""
    # Only GHSA groups and no answer: unknown.
    assert code_deps_calls.call_state([_go("GHSA-3vp4", None)], vulns) == ""
    # Any called hole wins.
    assert code_deps_calls.call_state([*groups, _go("GO-2024-2", True)], vulns) == "called"


def test_call_state_never_lowers_an_advisory_naming_no_function() -> None:
    vulns = [_advisory("GO-2026-5932", []), _advisory("GO-2023-2402", ["Client.Dial"])]
    no_symbols = [_go("GO-2026-5932", False)]
    assert code_deps_calls.call_state(no_symbols, vulns) == ""
    both = [_go("GO-2023-2402", False), _go("GO-2026-5932", False)]
    assert code_deps_calls.call_state(both, vulns) == ""
    assert code_deps_calls.call_state([_go("GO-2023-2402", False)], vulns) == "not_called"


def test_osv_scanner_runs_with_an_offline_safe_go_setup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    seen: dict[str, Any] = {}

    class Done:
        returncode, stdout, stderr = 0, "{}", ""

    def run(cmd: list[str], **kw: Any) -> Done:
        seen["cmd"], seen["env"] = cmd, kw["env"]
        seen["gopath_there"] = Path(kw["env"].get("GOPATH", "/nowhere")).is_dir()
        return Done()

    monkeypatch.setenv("GOFLAGS", "-mod=mod")
    monkeypatch.setattr(code_scan.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(code_scan.subprocess, "run", run)
    assert code_scan.run_tool(code_scan.osv_cmd("/repo"), ok_codes=code_scan.OSV_OK) == "{}"
    env = seen["env"]
    assert "--no-call-analysis=rust" in seen["cmd"]  # Rust's check runs build scripts
    assert env["GOPROXY"] == "https://proxy.golang.org"  # no "direct": never a git fetch
    assert env["GOVCS"] == "*:off" and env["CGO_ENABLED"] == "0" and env["GOTOOLCHAIN"] == "local"
    assert env["GOFLAGS"] == "-modcacherw"  # the user's -mod=mod is dropped
    assert seen["gopath_there"] and not Path(env["GOPATH"]).exists()  # deleted after the run
    # Other scanners get no Go setup.
    code_scan.run_tool(["trivy", "fs", "/repo"])
    assert seen["env"].get("GOVCS") != "*:off"


def test_frontend_library_gets_the_notes_too() -> None:
    install_notes({"CVE-2020-11022": {"e": "active"}}, {"CVE-2020-11022": ["exploit/jq"]})
    vulns = [{"severity": "medium", "summary": "XSS", "cve": ["CVE-2020-11022"], "below": "3.5.0"}]
    intel = exploit_data.load({"CVE-2020-11022"}, now=NOW)
    (lib,) = js_checks.library_findings("https://x/jq.js", "jquery", "3.4.1", vulns, intel)
    assert lib.severity == Severity.critical
    assert "CISA has seen CVE-2020-11022 used in attacks." in (lib.summary or "")
    assert lib.evidence["metasploit"] == ["exploit/jq"]


def test_a_go_hole_is_never_lowered_twice_for_the_same_reason(stated: None) -> None:
    report = osv_report("golang.org/x/text", "Go", "7.5", "CVE-2022-0001", **called(False))
    (row,) = holes(report, set())
    row = row.model_copy(
        update={"evidence": {**row.evidence, "advisory_packages": ["golang.org/x/text/encoding"]}}
    )
    reach = code_reach.Reach()
    reach.read_go("main.go", 'import "golang.org/x/text/language"\n')
    (ranked,) = code_reach.rank([row], reach)
    assert ranked.severity == Severity.medium  # the call check's step, not a second one


def test_skipped_groups_are_the_advisories_go_cant_see() -> None:
    go = {
        "ids": ["GO-2024-1", "CVE-2024-1"],
        "experimental_analysis": {"GO-2024-1": {"called": False}},
    }
    gin = {"ids": ["GHSA-3vp4-m3rf-835h", "CVE-2023-26125"], "max_severity": "7.3"}
    assert code_deps_calls.skipped_groups([go, gin]) == [gin]
    assert code_deps_calls.call_state([go, gin]) == "not_called"
    # With no GO- group nothing is skipped: the whole package stays unanswered.
    assert code_deps_calls.skipped_groups([gin]) == []
    assert code_deps._rated(7.3) == Severity.critical
    assert code_deps._rated(None) == Severity.medium
    assert code_deps.ORDER.index(Severity.info) < code_deps.ORDER.index(Severity.critical)
