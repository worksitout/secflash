"""Tests for the package answer of the MCP tool check_package (worker.jobs.package_check), with OSV
stubbed: the shape (advisories with id, severity, summary and the nearest fixed version, the lowest
version that fixes them all), malware from an OSV MAL- record or the install's own threat list, a
hole with no fix, the newest version used when none is given (and asked for nothing more), the
ecosystem names people use, refused input, and that the online source sends OSV only the package
name and version (respx). Pure: needs no database.
Uses: worker.jobs.package_check, worker.jobs.threats.osv, respx, httpx. Used by: pytest.
"""

import json
from collections.abc import Iterable

import httpx
import pytest
import respx

from worker.jobs import package_check as pc
from worker.jobs.threats import osv


def _adv(
    osv_id: str, fixed: list[str], severity: str = "high", kind: str = "package"
) -> osv.Advisory:
    return osv.Advisory(
        id=osv_id,
        aliases=[],
        cves=[f"CVE-2026-{osv_id[-4:]}"] if kind == "package" else [],
        kind=kind,
        title=f"Hole {osv_id}\nmore detail",
        severity=severity,
        packages=[osv.Affected("npm", "lodash", fixed), osv.Affected("npm", "other", ["9.9.9"])],
    )


class Stub:
    def __init__(self, advisories: list[osv.Advisory]) -> None:
        self.advisories = {a.id: a for a in advisories}
        self.asked: list[tuple[str, str, str | None]] = []

    def ids(self, ecosystem: str, name: str, version: str | None) -> set[str]:
        self.asked.append((ecosystem, name, version))
        return set(self.advisories)

    def records(self, ecosystem: str, ids: list[str]) -> Iterable[osv.Advisory]:
        return [self.advisories[i] for i in ids]


def _no_newest() -> str:
    raise AssertionError("asked for the newest version although one was given")


def test_holes_with_fixes_give_the_lowest_version_that_fixes_them_all() -> None:
    stub = Stub([_adv("GHSA-0001", ["4.17.19"], "medium"), _adv("GHSA-0002", ["4.17.21"])])
    out = pc.answer("npm", "lodash", "4.17.15", stub, _no_newest)
    assert stub.asked == [("npm", "lodash", "4.17.15")]
    assert out["version"] == "4.17.15" and out["version_given"] is True
    assert [a["id"] for a in out["advisories"]] == ["GHSA-0002", "GHSA-0001"]  # worst first
    first = out["advisories"][0]
    assert set(first) == {
        "id",
        "cves",
        "severity",
        "summary",
        "fixed_version",
        "fixed_in",
        "malicious",
    }
    assert first["summary"] == "Hole GHSA-0002" and first["fixed_version"] == "4.17.21"
    assert out["lowest_fixing_version"] == "4.17.21"
    assert out["fixed_version_exists"] is True and out["unfixed"] == []
    assert out["clean"] is False and out["malicious"] is False and out["source"] == "OSV.dev"


def test_a_hole_with_no_fix_leaves_no_lowest_version() -> None:
    stub = Stub([_adv("GHSA-0003", ["4.17.21"]), _adv("GHSA-0004", [])])
    out = pc.answer("npm", "lodash", "4.17.15", stub, _no_newest)
    assert out["fixed_version_exists"] is False and out["unfixed"] == ["GHSA-0004"]
    assert out["lowest_fixing_version"] is None


def test_malware_from_osv_or_the_installs_threat_list() -> None:
    mal = pc.answer(
        "npm",
        "lodash",
        "1.0.0",
        Stub([_adv("MAL-2026-1", [], "critical", "malicious")]),
        _no_newest,
    )
    assert mal["malicious"] is True and mal["advisories"][0]["malicious"] is True
    assert mal["clean"] is False and mal["fixed_version_exists"] is None
    listed = pc.answer("npm", "lodash", "1.0.0", Stub([]), _no_newest, ["MAL-2026-9"])
    assert listed["malicious"] is True and listed["on_threat_list"] == ["MAL-2026-9"]
    clean = pc.answer("npm", "lodash", "1.0.0", Stub([]), _no_newest)
    assert clean["clean"] is True and clean["advisories"] == []


def test_without_a_version_the_newest_is_checked() -> None:
    stub = Stub([])
    out = pc.answer("npm", "lodash", None, stub, lambda: "4.17.21")
    assert stub.asked == [("npm", "lodash", "4.17.21")]
    assert out["version"] == "4.17.21" and out["version_given"] is False
    assert "newest" in out["note"]
    unknown = Stub([_adv("GHSA-0005", ["2.0.0"])])
    out = pc.answer("Go", "example.com/x", None, unknown, lambda: "")
    assert unknown.asked == [("Go", "example.com/x", None)] and out["version"] is None
    assert out["lowest_fixing_version"] is None and "any version" in out["note"]


def test_ecosystem_names_and_refused_input() -> None:
    assert pc.ecosystem_of("pypi") == "PyPI" and pc.ecosystem_of("pip") == "PyPI"
    assert pc.ecosystem_of("Cargo") == "crates.io" and pc.ecosystem_of("composer") == "Packagist"
    assert pc.ecosystem_of("golang") == "Go" and pc.ecosystem_of("RubyGems") == "RubyGems"
    assert set(pc.ECOSYSTEMS) >= {"npm", "PyPI", "Go", "crates.io", "Maven", "NuGet", "RubyGems"}
    with pytest.raises(pc.Refused, match="Unknown ecosystem"):
        pc.ecosystem_of("cobol")
    for name, version in (("", None), ("a b", None), ("x" * 300, None), ("ok", "1 2")):
        with pytest.raises(pc.Refused):
            pc.clean(name, version)
    assert pc.clean(" lodash ", " ") == ("lodash", None)


@respx.mock
def test_the_online_source_sends_osv_only_the_name_and_version() -> None:
    query = respx.post(osv.QUERY_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-xxxx-0001"}]}]})
    )
    record = {
        "id": "GHSA-xxxx-0001",
        "summary": "Prototype pollution",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "lodash"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
            }
        ],
    }
    fetch = respx.get(f"{osv.BUCKET}/npm/GHSA-xxxx-0001.json").mock(
        return_value=httpx.Response(200, json=record)
    )
    with httpx.Client() as client:
        out = pc.answer("npm", "lodash", "4.17.15", pc.OsvOnline(client), _no_newest)
    sent = json.loads(query.calls[0].request.content)
    assert sent == {
        "queries": [{"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.15"}]
    }
    assert fetch.called and out["lowest_fixing_version"] == "4.17.21"
    assert out["advisories"][0]["summary"] == "Prototype pollution"
