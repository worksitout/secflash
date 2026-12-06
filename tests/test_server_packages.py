"""Tests for the host's unpatched packages: the files host-audit returns become a small root folder
for Trivy, its report becomes findings worst first (known-exploited holes are critical, one row
per package, the lesser ones rolled up) and every failure is a note, never a failed audit.

Uses: worker.jobs.server.packages. Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from core.findings import Severity
from worker.jobs.server import packages

HOST = "box.example"
FILES = {"etc/os-release": "ID=ubuntu\n", "var/lib/dpkg/status": "Package: openssl\n"}


def _vuln(pkg: str, cve: str, severity: str, fixed: str = "2.0") -> dict[str, Any]:
    return {
        "VulnerabilityID": cve,
        "PkgName": pkg,
        "InstalledVersion": "1.0",
        "FixedVersion": fixed,
        "Severity": severity,
        "Title": f"{cve} title",
    }


REPORT = {
    "Results": [
        {
            "Target": "ubuntu 24.04",
            "Vulnerabilities": [
                _vuln("openssl", "CVE-2026-1", "CRITICAL"),
                _vuln("openssl", "CVE-2026-2", "HIGH"),
                _vuln("curl", "CVE-2026-3", "HIGH"),
                _vuln("bash", "CVE-2026-4", "MEDIUM"),
                _vuln("tar", "CVE-2026-5", "LOW"),
                _vuln("tar", "CVE-2026-5", "LOW"),  # the same hole listed twice for one package
            ],
        },
        {"Target": "other"},
    ]
}


@pytest.fixture(autouse=True)
def _no_kev(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(packages, "exploited_cves", lambda cves: set())


def test_files_are_written_under_a_root_folder_and_only_there(tmp_path: Path) -> None:
    packages.write_root(tmp_path, {**FILES, "../../escape": "no", "/etc/abs": "no"})
    assert (tmp_path / "var/lib/dpkg/status").read_text() == FILES["var/lib/dpkg/status"]
    assert not (tmp_path.parent.parent / "escape").exists()
    assert not (tmp_path / "etc/abs").exists()


def test_report_summary_counts_fixable_holes_per_severity() -> None:
    _, data = packages.findings_from_report(REPORT, HOST)
    assert data["fixable"] == 5
    assert data["counts"] == {"critical": 1, "high": 2, "medium": 1, "low": 1}
    top = data["top"][0]
    assert top["package"] == "openssl" and top["installed"] == "1.0" and top["fixed"] == "2.0"
    assert top["worst"] == "critical" and top["holes"] == 2
    assert top["cves"] == ["CVE-2026-1", "CVE-2026-2"]


def test_one_finding_per_serious_package_and_one_roll_up_for_the_rest() -> None:
    findings, _ = packages.findings_from_report(REPORT, HOST)
    by_id = {f.check_id: f for f in findings}
    assert by_id["server.package.openssl"].severity == Severity.critical
    assert by_id["server.package.curl"].severity == Severity.medium
    rollup = by_id["server.packages.other"]
    assert rollup.severity == Severity.info and "2" in rollup.title
    assert [f.check_id for f in findings][0] == "server.package.openssl"


def test_a_known_exploited_hole_makes_the_package_critical(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(packages, "exploited_cves", lambda cves: {"CVE-2026-3"})
    findings, data = packages.findings_from_report(REPORT, HOST)
    curl = next(f for f in findings if f.check_id == "server.package.curl")
    assert curl.severity == Severity.critical
    assert curl.evidence["known_exploited"] == ["CVE-2026-3"]
    assert data["known_exploited"] == 1


def test_a_kernel_package_says_to_upgrade_and_reboot_not_apt_install() -> None:
    kernel = _vuln("linux-modules-7.0.0-30-generic", "CVE-2026-9", "HIGH")
    findings, _ = packages.findings_from_report({"Results": [{"Vulnerabilities": [kernel]}]}, HOST)
    assert "reboot" in findings[0].fix
    assert "--only-upgrade" not in findings[0].fix


def test_a_clean_report_has_no_findings() -> None:
    findings, data = packages.findings_from_report({"Results": []}, HOST)
    assert findings == [] and data["fixable"] == 0


def test_serious_findings_are_capped_with_the_total_kept() -> None:
    many = [_vuln(f"pkg{i}", f"CVE-2026-{1000 + i}", "HIGH") for i in range(60)]
    findings, data = packages.findings_from_report({"Results": [{"Vulnerabilities": many}]}, HOST)
    assert (
        len([f for f in findings if f.check_id.startswith("server.package.")]) == packages.MAX_ROWS
    )
    assert data["fixable"] == 60 and len(data["top"]) == packages.MAX_ROWS


def test_an_unsupported_box_is_a_note() -> None:
    findings, data = packages.check({"supported": False, "files": {}}, HOST)
    assert findings == []
    assert data == {
        "checked": False,
        "reason": "This server doesn't use Debian or Ubuntu packages.",
    }


def test_a_trivy_failure_is_a_note_never_a_failed_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(root: Path) -> dict[str, Any]:
        raise packages.TrivyFailed("no database")

    monkeypatch.setattr(packages, "run_trivy", broken)
    findings, data = packages.check({"supported": True, "files": FILES}, HOST)
    assert findings == []
    assert data["checked"] is False and "no database" in data["reason"]


def test_check_runs_trivy_on_the_files(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, str] = {}

    def fake(root: Path) -> dict[str, Any]:
        seen["status"] = (root / "var/lib/dpkg/status").read_text()
        return REPORT

    monkeypatch.setattr(packages, "run_trivy", fake)
    findings, data = packages.check({"supported": True, "files": FILES}, HOST)
    assert seen["status"] == FILES["var/lib/dpkg/status"]
    assert data["checked"] is True and data["fixable"] == 5 and findings


def test_run_trivy_asks_for_fixable_os_packages_and_parses_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []

    class Done:
        returncode = 0
        stdout = json.dumps(REPORT)
        stderr = ""

    def fake_run(cmd: list[str], **kw: Any) -> Done:
        calls.append(cmd)
        return Done()

    monkeypatch.setattr(packages.shutil, "which", lambda name: "/usr/bin/trivy")
    monkeypatch.setattr(packages.subprocess, "run", fake_run)
    assert packages.run_trivy(tmp_path) == REPORT
    cmd = calls[0]
    assert cmd[:2] == ["/usr/bin/trivy", "rootfs"] and cmd[-1] == str(tmp_path)
    assert "--ignore-unfixed" in cmd and "--skip-java-db-update" in cmd
    assert cmd[cmd.index("--scanners") + 1] == "vuln"
    assert cmd[cmd.index("--pkg-types") + 1] == "os"


STATUS = """Package: libssl3
Status: install ok installed
Source: openssl
Version: 3.0.11-1~deb12u2

Package: curl
Status: install ok installed
Version: 7.88.1-10+deb12u5

Package: libfoo
Status: install ok installed
Source: foo (1.2-3)
Version: 1.2-3+b1

Package: removed
Status: deinstall ok config-files
Version: 1.0

Package: libssl-dev
Status: install ok installed
Source: openssl
Version: 3.0.11-1~deb12u2
"""


def test_the_dpkg_list_gives_source_names_and_versions_of_whats_installed() -> None:
    assert packages.dpkg_packages(STATUS) == [
        ("curl", "7.88.1-10+deb12u5"),
        ("foo", "1.2-3"),
        ("openssl", "3.0.11-1~deb12u2"),
    ]
    assert packages.dpkg_packages("") == []


def test_the_release_gets_osvs_name_for_it() -> None:
    assert packages.osv_ecosystem('ID=debian\nVERSION_ID="12"\n') == "Debian:12"
    assert (
        packages.osv_ecosystem('ID=ubuntu\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble)"\n')
        == "Ubuntu:24.04:LTS"
    )
    assert packages.osv_ecosystem('ID=ubuntu\nVERSION_ID="24.10"\n') == "Ubuntu:24.10"
    assert packages.osv_ecosystem('ID=raspbian\nID_LIKE=debian\nVERSION_ID="12"\n') == "Debian:12"
    assert packages.osv_ecosystem("ID=fedora\nVERSION_ID=40\n") is None
    assert packages.osv_ecosystem("ID=debian\n") is None  # testing has no release number
