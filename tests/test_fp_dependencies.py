"""False-positive fixes for dependency findings: indirect packages capped below critical unless
KEV or high EPSS, dev packages marked from the lockfile and put into the SBOM, and RUSTSEC
"unmaintained" notices filed as info instead of "security holes".

Uses: worker.jobs.code_deps, code_licenses. Used by: `pytest`.
"""

import json
from pathlib import Path
from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs import code_deps, code_dev_only, code_licenses
from worker.jobs.security.exploit_data import ExploitData


def _report(name: str, eco: str, score: str, root: str = "/r", **vuln: Any) -> dict[str, Any]:
    v = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-0001"], "summary": "bad", **vuln}
    return {
        "results": [
            {
                "source": {"path": f"{root}/package-lock.json"},
                "packages": [
                    {
                        "package": {"name": name, "version": "1.0.0", "ecosystem": eco},
                        "vulnerabilities": [v],
                        "groups": [{"ids": [v["id"]], "max_severity": score}],
                    }
                ],
            }
        ]
    }


def test_indirect_package_is_capped_at_medium_unless_likely_exploited(tmp_path: Path) -> None:
    root = str(tmp_path)
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"direct-lib": "1"}}))
    report = _report("deep-lib", "npm", "9.8", root)
    (f,) = code_deps.osv_findings(report, "me/shop", root)
    assert f.severity == Severity.medium and f.evidence and f.evidence["indirect"] is True
    direct = _report("direct-lib", "npm", "9.8", root)
    (g,) = code_deps.osv_findings(direct, "me/shop", root)
    assert g.severity == Severity.critical
    # high EPSS keeps critical
    intel = ExploitData()
    intel.epss = {"CVE-2026-0001": (0.5, 0.99)}
    (h,) = code_deps.osv_findings(report, "me/shop", root, intel)
    assert h.severity == Severity.critical
    # no package.json: unknown, not capped
    (tmp_path / "package.json").unlink()
    (u,) = code_deps.osv_findings(report, "me/shop", root)
    assert u.severity == Severity.critical


def test_dev_only_with_high_epss_is_not_lowered() -> None:
    f = FindingIn(
        check_id="code.dependency",
        category="code",  # type: ignore[arg-type]
        severity=Severity.critical,
        title="x",
        evidence={"package": "p", "ecosystem": "npm", "version": "1", "epss_percent": 40.0},
    )
    dev = {("npm", "p", "1")}
    (out,) = code_deps.rank_by_exposure([f], dev, set(), lambda e, n: n)
    assert out.severity == Severity.critical
    low = f.model_copy(update={"evidence": {**(f.evidence or {}), "epss_percent": 0.2}})
    (out2,) = code_deps.rank_by_exposure([low], dev, set(), lambda e, n: n)
    assert out2.severity == Severity.medium


def test_nested_copy_of_a_direct_package_is_indirect(tmp_path: Path) -> None:
    """The app chose zod 4; the hole is in the zod 3 another package carries inside itself."""
    root = str(tmp_path)
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"zod": "^4"}}))
    lock = {
        "packages": {
            "node_modules/zod": {"version": "4.6.7"},
            "node_modules/chromium-bidi/node_modules/zod": {"version": "1.0.0"},
        }
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    (f,) = code_deps.osv_findings(_report("zod", "npm", "9.8", root), "me/shop", root)
    assert f.severity == Severity.medium and (f.evidence or {})["indirect"] is True


def test_unmaintained_notice_is_info_and_not_a_hole() -> None:
    report = _report(
        "old-crate",
        "crates.io",
        "",
        id="RUSTSEC-2024-0001",
        aliases=[],
        database_specific={"informational": "unmaintained"},
        summary="old-crate is unmaintained",
    )
    out = code_deps.osv_findings(report, "me/shop", "/r")
    assert [f.severity for f in out] == [Severity.info]
    assert out[0].title == "old-crate 1.0.0 is no longer maintained"
    assert "hole" not in out[0].title


def test_unmaintained_marker_on_the_affected_entry_counts() -> None:
    """RUSTSEC's own shape: the marker sits on each affected entry, not on the advisory."""
    report = _report(
        "bincode",
        "crates.io",
        "",
        id="RUSTSEC-2025-0141",
        aliases=[],
        database_specific={"license": "CC0-1.0"},
        affected=[{"database_specific": {"informational": "unmaintained", "cvss": None}}],
    )
    out = code_deps.osv_findings(report, "me/shop", "/r")
    assert [f.severity for f in out] == [Severity.info]
    assert out[0].title == "bincode 1.0.0 is no longer maintained"


def test_mixed_notice_and_hole_gives_both() -> None:
    rep = _report("c", "crates.io", "7.5")
    pkg = rep["results"][0]["packages"][0]
    pkg["vulnerabilities"].append(
        {"id": "RUSTSEC-1", "database_specific": {"informational": "unmaintained"}}
    )
    pkg["groups"].append({"ids": ["RUSTSEC-1"]})
    out = code_deps.osv_findings(rep, "me/shop", "/r")
    titles = sorted(f.title for f in out)
    assert titles == ["c 1.0.0 has 1 known security hole", "c 1.0.0 is no longer maintained"]


def test_sbom_marks_dev_packages_from_the_lockfile(tmp_path: Path) -> None:
    lock = {
        "packages": {
            "": {"name": "shop"},
            "node_modules/jest": {"version": "29.0.0", "dev": True},
            "node_modules/next": {"version": "15.0.0"},
            "node_modules/both": {"version": "1.0.0", "dev": True},
            "node_modules/x/node_modules/both": {"version": "1.0.0"},
        }
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    assert code_licenses.npm_dev_packages(tmp_path) == {("jest", "29.0.0")}
    dev = code_dev_only.dev_packages(tmp_path)
    assert dev == {("npm", "jest", "29.0.0")}
    raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "type": "library",
                    "name": "jest",
                    "version": "29.0.0",
                    "purl": "pkg:npm/jest@29.0.0",
                },
                {
                    "type": "library",
                    "name": "next",
                    "version": "15.0.0",
                    "purl": "pkg:npm/next@15.0.0",
                },
            ],
        }
    )
    doc = code_licenses.sbom_doc(raw, "me/shop", "/repo", [], dev)
    from worker.jobs.threats import inventory

    exposure = {i.name: i.exposure for i in inventory.items_from_sbom(doc)}
    assert exposure == {"jest": "dev", "next": "shipped"}
