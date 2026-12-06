"""Tests for a lockfile that holds several vulnerable versions of one package: they share one
finding that lists every version (a second finding at the same place was once dropped), rated by
the worst, and the readers of that evidence (dev only, live site, code use, pull-request review).
Uses: worker.jobs.code_deps, code_deps_rows, code_reach, change_review.steps. Used by: pytest.
"""

from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs import code_deps, code_reach
from worker.jobs.change_review import steps
from worker.jobs.code_deps_rows import versions_of
from worker.jobs.security.exploit_data import ExploitData

REPO = "me/shop"
PLACE = "me/shop/package-lock.json#npm:left-pad"


def _pkg(version: str, score: str, vuln_id: str, fixed: str, **vuln: Any) -> dict[str, Any]:
    v = {
        "id": vuln_id,
        "aliases": [f"CVE-2026-000{vuln_id[-1]}"],
        "summary": f"hole {vuln_id}",
        "affected": [{"ranges": [{"events": [{"fixed": fixed}]}]}],
        **vuln,
    }
    return {
        "package": {"name": "left-pad", "version": version, "ecosystem": "npm"},
        "vulnerabilities": [v],
        "groups": [{"ids": [vuln_id], "max_severity": score}],
    }


def _report(*packages: dict[str, Any]) -> dict[str, Any]:
    return {"results": [{"source": {"path": "/r/package-lock.json"}, "packages": list(packages)}]}


TWO = _report(_pkg("2.4.0", "5.0", "GHSA-2", "2.4.1"), _pkg("1.0.0", "9.1", "GHSA-1", "1.0.3"))


def test_two_versions_share_one_finding_that_lists_both() -> None:
    (f,) = code_deps.osv_findings(TWO, REPO, "/r")
    assert f.location == PLACE and f.check_id == "code.dependency"
    assert f.title == "left-pad has 2 known security holes in 2 versions"
    assert f.severity == Severity.critical  # the worst version decides
    assert f.summary == "hole GHSA-1"
    ev = f.evidence
    assert ev["version"] == "1.0.0, 2.4.0" and versions_of(ev) == ["1.0.0", "2.4.0"]
    assert ev["versions"] == [
        {
            "version": "1.0.0",
            "severity": "critical",
            "ids": ["GHSA-1"],
            "highest_cvss": 9.1,
            "fixed_in": ["1.0.3"],
        },
        {
            "version": "2.4.0",
            "severity": "medium",
            "ids": ["GHSA-2"],
            "highest_cvss": 5.0,
            "fixed_in": ["2.4.1"],
        },
    ]
    assert ev["ids"] == ["GHSA-1", "GHSA-2"] and ev["highest_cvss"] == 9.1
    assert ev["fixed_in"] == ["1.0.3", "2.4.1"] and len(ev["links"]) == 2
    assert "1.0.0 to 1.0.3 or later; 2.4.0 to 2.4.1 or later" in f.fix


def test_one_version_keeps_the_row_it_always_had() -> None:
    one = _report(_pkg("1.0.0", "9.1", "GHSA-1", "1.0.3"))
    (f,) = code_deps.osv_findings(one, REPO, "/r")
    assert f.location == PLACE and f.title == "left-pad 1.0.0 has 1 known security hole"
    assert f.evidence["version"] == "1.0.0" and "versions" not in f.evidence
    assert f.fix == "Update left-pad to 1.0.3 or later, then rebuild the lockfile."
    # The same version listed twice by the scanner is still one version.
    (g,) = code_deps.osv_findings(_report(*one["results"][0]["packages"] * 2), REPO, "/r")
    assert g == f


def test_same_package_in_another_lockfile_or_ecosystem_is_its_own_finding() -> None:
    other = _pkg("1.0.0", "9.1", "GHSA-1", "1.0.3")
    other["package"]["ecosystem"] = "PyPI"
    out = code_deps.osv_findings(
        _report(_pkg("2.4.0", "5.0", "GHSA-2", "2.4.1"), other), REPO, "/r"
    )
    assert len(out) == 2 and len({f.location for f in out}) == 2


def test_dev_only_needs_every_version_and_the_worst_shipped_one_rates_the_row() -> None:
    (f,) = code_deps.osv_findings(TWO, REPO, "/r")
    old, new = ("npm", "left-pad", "1.0.0"), ("npm", "left-pad", "2.4.0")

    def rank(dev: set[tuple[str, str, str]], live: set[tuple[str, str, str]]) -> FindingIn:
        (out,) = code_deps.rank_by_exposure([f], dev, live, lambda e, n: n)
        return out

    # Only the critical version is dev only: it drops to medium, the shipped one keeps medium.
    part = rank({old}, set())
    assert part.severity == Severity.medium and "dev_only" not in part.evidence
    assert "1 of its 2 versions are dev only" in part.summary
    assert [v.get("dev_only") for v in part.evidence["versions"]] == [True, None]
    assert [v["severity"] for v in part.evidence["versions"]] == ["medium", "medium"]
    # Only the lesser version is dev only: nothing about the row's rating changes.
    assert rank({new}, set()).severity == Severity.critical
    # Both are dev only: one step lower and marked.
    both = rank({old, new}, set())
    assert both.severity == Severity.medium and both.evidence["dev_only"] is True
    # One version is on the live site: raised and marked, dev or not.
    live = rank({old, new}, {new})
    assert live.evidence["on_live_site"] is True and "dev_only" not in live.evidence
    assert [v["severity"] for v in live.evidence["versions"]] == ["medium", "critical"]
    assert rank(set(), set()) == f


def test_kev_row_names_only_the_versions_with_the_exploited_hole() -> None:
    intel = ExploitData()
    intel.kev = {"CVE-2026-0002": {"vulnerabilityName": "Left pad", "dateAdded": "2026-01-01"}}
    out = {f.check_id: f for f in code_deps.osv_findings(TWO, REPO, "/r", intel)}
    kev = out["code.exploited"]
    assert kev.location == PLACE and kev.evidence["version"] == "2.4.0"
    assert kev.title.startswith("left-pad 2.4.0: attackers are using CVE-2026-0002")
    assert out["code.dependency"].evidence["version"] == "1.0.0, 2.4.0"


def test_malicious_version_and_a_holed_version_each_get_their_row() -> None:
    bad = _pkg("3.0.0", "", "MAL-2026-1", "")
    out = {
        f.check_id: f
        for f in code_deps.osv_findings(_report(bad, *TWO["results"][0]["packages"]), REPO, "/r")
    }
    assert out["code.malicious"].title == "left-pad 3.0.0 is a known malicious package"
    assert out["code.dependency"].evidence["version"] == "1.0.0, 2.4.0"


def test_unmaintained_notice_for_two_versions_is_one_row() -> None:
    gone = {"database_specific": {"informational": "unmaintained"}}
    report = _report(
        _pkg("1.0.0", "", "RUSTSEC-1", "", **gone), _pkg("2.0.0", "", "RUSTSEC-1", "", **gone)
    )
    (f,) = code_deps.osv_findings(report, REPO, "/r")
    assert f.location == PLACE + "~notice" and f.severity == Severity.info
    assert f.title == "left-pad 1.0.0, 2.0.0 is no longer maintained" and f.evidence["ids"] == [
        "RUSTSEC-1"
    ]


def test_code_use_cap_lowers_the_versions_with_the_row() -> None:
    (f,) = code_deps.osv_findings(TWO, REPO, "/r")
    reach = code_reach.Reach()
    reach.files["js"] = 3  # JavaScript was read and nothing imports the package
    (out,) = code_reach.rank([f], reach)
    assert out.evidence["code_use"] == code_reach.NONE and out.severity == Severity.medium
    assert [v["severity"] for v in out.evidence["versions"]] == ["medium", "medium"]


def test_pull_request_review_counts_a_row_as_new_when_any_version_is() -> None:
    (f,) = code_deps.osv_findings(TWO, REPO, "/r")
    assert steps._is_new(f, {("npm", "left-pad", "2.4.0")})
    assert not steps._is_new(f, {("npm", "left-pad", "9.9.9")})
