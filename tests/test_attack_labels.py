"""Tests for the ATT&CK technique labels: the committed table's shape, that every label on a code
and every ID on the coverage map is in it, that detection codes all carry one, what the dashboard's
catalogue gets, and the checker that compares the table with MITRE's data file (run by hand against
the real 55 MB file; here against a small bundle in the same shape): a revoked, deprecated, unknown
or renamed technique fails, and so does a file of another release.

Uses: core.codes (attack, attack_check, export). Used by: pytest.
"""

import json
import re
from pathlib import Path
from typing import Any

from core.codes import CODES
from core.codes.attack import ATTACK_VERSION, TECHNIQUES, technique
from core.codes.attack_check import main, problems
from core.codes.export import render

ROOT = Path(__file__).resolve().parents[1]
COVERAGE = ROOT / "web" / "src" / "lib" / "attackCoverage.ts"
ID = r"T\d{4}(?:\.\d{3})?"


def _pattern(n: int, tid: str, name: str, **more: Any) -> dict[str, Any]:
    ref = {"source_name": "mitre-attack", "external_id": tid}
    return {
        "type": "attack-pattern",
        "id": f"attack-pattern--{n}",
        "name": name,
        "external_references": [{"source_name": "capec", "external_id": "CAPEC-1"}, ref],
        **more,
    }


def _bundle(*patterns: dict[str, Any], version: str = ATTACK_VERSION) -> dict[str, Any]:
    collection = {"type": "x-mitre-collection", "x_mitre_version": version}
    return {"type": "bundle", "objects": [collection, *patterns]}


def test_the_table_is_ids_and_names_only() -> None:
    assert re.fullmatch(r"\d+\.\d+", ATTACK_VERSION)
    assert list(TECHNIQUES) == sorted(TECHNIQUES)
    for tid, name in TECHNIQUES.items():
        assert re.fullmatch(ID, tid), tid
        assert name and name == name.strip(), tid


def test_a_technique_links_to_its_page_on_mitre() -> None:
    key = technique("T1098.004")
    assert key is not None and key.label == "T1098.004 SSH Authorized Keys"
    assert key.url == "https://attack.mitre.org/techniques/T1098/004/"
    brute = technique("T1110")
    assert brute is not None and brute.url == "https://attack.mitre.org/techniques/T1110/"
    assert technique("T9999") is None


def test_every_label_on_a_code_is_in_the_table() -> None:
    labelled = [c for c in CODES if c.attack]
    assert len(labelled) > 60
    for c in labelled:
        assert len(set(c.attack)) == len(c.attack) <= 2, c.code
        for tid in c.attack:
            assert tid in TECHNIQUES, f"{c.code}: unknown technique {tid}"


def test_every_detection_code_has_a_technique() -> None:
    codes = [c for c in CODES if c.group_code == "DET" and not c.catch_all]
    # the host watch's 23, the site content watch's 10 and the malware watch's 3
    assert len(codes) == 36
    assert all(c.attack for c in codes)


def test_server_cloud_and_app_findings_are_labelled() -> None:
    by = {c.code: c.attack for c in CODES}
    assert by["SF-SRV-208"] == ("T1098.004",)  # a new SSH key
    assert by["SF-SRV-303"] == ("T1548.003",)  # sudo without a password
    assert by["SF-CLD-102"] == ("T1133",)  # a firewall rule open to everyone
    assert by["SF-SEC-713"] == ("T1195.001",)  # a malicious package
    assert by["SF-EXP-307"] == ("T1552.001",)  # a readable .env file
    assert by["SF-SEC-101"] == ()  # a missing header serves no one technique


def test_every_id_on_the_coverage_map_is_in_the_table() -> None:
    ids = set(re.findall(rf"'({ID})'", COVERAGE.read_text(encoding="utf-8")))
    assert len(ids) > 40
    assert ids <= set(TECHNIQUES), sorted(ids - set(TECHNIQUES))


def test_the_dashboard_catalogue_carries_the_labels_in_use() -> None:
    data = json.loads(render())
    used = {tid for c in CODES for tid in c.attack}
    table = data["attack"]
    assert table["version"] == ATTACK_VERSION and table["title"] == "MITRE ATT&CK"
    assert {t["id"] for t in table["techniques"]} == used
    assert all(
        t["url"].startswith("https://attack.mitre.org/techniques/") for t in table["techniques"]
    )
    by = {c["code"]: c for c in data["codes"]}
    assert by["SF-DET-101"]["attack"] == ["T1098.004"] and by["SF-SEC-101"]["attack"] == []


def test_the_checker_passes_a_matching_file() -> None:
    bundle = _bundle(_pattern(1, "T1110", "Brute Force"), _pattern(2, "T1053.003", "Cron"))
    assert problems({"T1110": "Brute Force", "T1053.003": "Cron"}, ATTACK_VERSION, bundle) == []


def test_the_checker_fails_a_revoked_id_and_names_its_replacement() -> None:
    old = _pattern(1, "T1562.004", "Disable or Modify System Firewall", revoked=True)
    new = _pattern(2, "T1686", "Disable or Modify System Firewall")
    moved = {
        "type": "relationship",
        "relationship_type": "revoked-by",
        "source_ref": old["id"],
        "target_ref": new["id"],
    }
    table = {"T1562.004": "Disable or Modify System Firewall"}
    assert problems(table, ATTACK_VERSION, _bundle(old, new, moved)) == [
        "T1562.004 (Disable or Modify System Firewall) is revoked, now T1686"
    ]


def test_the_checker_fails_unknown_deprecated_and_renamed_ids() -> None:
    bundle = _bundle(
        _pattern(1, "T1110", "Brute Force"),
        _pattern(2, "T1053", "Scheduled Task/Job", x_mitre_deprecated=True),
    )
    table = {"T1110": "Brute Forcing", "T1053": "Scheduled Task/Job", "T9999": "Made Up"}
    assert problems(table, ATTACK_VERSION, bundle) == [
        "T1053 (Scheduled Task/Job) is deprecated",
        "T1110 is called 'Brute Force', the table says 'Brute Forcing'",
        "T9999 (Made Up) is not in the file",
    ]


def test_a_live_technique_wins_over_a_revoked_one_with_the_same_id() -> None:
    bundle = _bundle(
        _pattern(1, "T1110", "Brute Force"), _pattern(2, "T1110", "Old Name", revoked=True)
    )
    assert problems({"T1110": "Brute Force"}, ATTACK_VERSION, bundle) == []


def test_the_checker_fails_a_file_of_another_release() -> None:
    bundle = _bundle(_pattern(1, "T1110", "Brute Force"), version="99.0")
    (line,) = problems({"T1110": "Brute Force"}, ATTACK_VERSION, bundle)
    assert ATTACK_VERSION in line and "99.0" in line


def test_the_command_exits_1_on_a_bad_file_and_2_without_one(tmp_path: Path) -> None:
    path = tmp_path / "enterprise-attack.json"
    path.write_text(json.dumps(_bundle(_pattern(1, "T1110", "Brute Force"))), encoding="utf-8")
    assert main([str(path)]) == 1  # the other techniques of the table are missing from it
    assert main([]) == 2


def test_git_ignores_the_data_file() -> None:
    assert "enterprise-attack*.json" in (ROOT / ".gitignore").read_text(encoding="utf-8")
