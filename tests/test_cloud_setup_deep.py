"""Tests for deep image scans: what the code scan reads in a base image besides its operating
system packages when the Settings switch is on. Trivy is the same fake as in
tests/test_cloud_setup_images.py; its answer is tests/fixtures/code_scan/trivy_image_deep.json, a
hand-made report in the shape of Trivy 0.75's JSON. Covered: the switch off gives the command
from before the switch, flag for flag; the deep command and the lighter one for newer tags; the
Java index lands in the shared Trivy cache; library holes grouped per package under the image's
one issue; keys as kind and place with the value kept nowhere; settings faults mapped to the
right code without doubling the Dockerfile checks; a deep read that runs out of time falls back
to the plain one; what a plain read can't close stays open; what the reads cost is recorded.

Uses: worker.jobs.cloud_setup (images, image_deep), core.codes, core.findings,
tests.test_cloud_setup_images (the fake Trivy). Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from core.codes import resolve
from core.config import get_settings
from core.findings import Severity
from tests.test_cloud_setup_images import REAL_RUN, REPO, SAFE, SHA, FakeTrivy, _write
from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import image_deep, images

DEEP_REPORT = json.loads(
    (Path(__file__).parent / "fixtures" / "code_scan" / "trivy_image_deep.json").read_text(
        encoding="utf-8"
    )
)
VALUE = "VALUE-THAT-MUST-NOT-BE-KEPT"
IMAGE = "ghcr.io/acme/base:1.4"
TODAY = [
    "/usr/local/bin/trivy", "image", "--image-src", "remote", "--scanners", "vuln",
    "--pkg-types", "os", "--ignore-unfixed", "--format", "json", "--quiet",
    "--skip-java-db-update", "--disable-telemetry", "--skip-version-check",
    "--max-image-size", "2GB", "--timeout", "270s", IMAGE,
]  # fmt: skip


@pytest.fixture
def trivy(monkeypatch: pytest.MonkeyPatch) -> FakeTrivy:
    fake = FakeTrivy(DEEP_REPORT)
    monkeypatch.setattr(images, "run_trivy", REAL_RUN)  # conftest turns it off for every test
    monkeypatch.setattr(images.shutil, "which", lambda name: f"/usr/local/bin/{name}")
    monkeypatch.setattr(images.subprocess, "run", fake)
    monkeypatch.setattr(images, "exploited_cves", lambda cves: {"CVE-2021-44228"} & set(cves))
    return fake


def _scan(tmp_path: Path, deep: bool = True) -> cloud_setup.SetupScan:
    _write(tmp_path / "repo", "Dockerfile", f"FROM {IMAGE}" + SAFE)
    return cloud_setup.scan(tmp_path / "repo", REPO, SHA, [], [], [], tmp_path, deep)


def test_the_switch_off_gives_the_command_from_before_it(trivy: FakeTrivy, tmp_path: Path) -> None:
    assert images.command("/usr/local/bin/trivy", images.parse_ref(IMAGE)) == TODAY
    scan = _scan(tmp_path, deep=False)
    (call,) = trivy.calls
    assert call["cmd"] == TODAY
    assert "GOMEMLIMIT" not in call["env"]
    # The plain read's report has no libraries, keys or settings in it; were they there, the
    # row still wouldn't carry keys or settings.
    (row,) = scan.data["images"]
    assert row["deep"] is False and "keys" not in row and "settings" not in row
    assert {f.check_id for f in scan.findings} == {"code.image.holes"}


def test_the_deep_command_adds_libraries_keys_and_settings(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    row = images.scan_image(IMAGE, tmp_path, images.DEEP)
    (call,) = trivy.calls
    assert call["cmd"] == [
        "/usr/local/bin/trivy", "image", "--image-src", "remote", "--scanners", "vuln,secret",
        "--pkg-types", "os,library", "--image-config-scanners", "misconfig,secret",
        "--ignore-unfixed", "--format", "json", "--quiet", "--list-all-pkgs=false",
        "--parallel", "2", "--disable-telemetry", "--skip-version-check",
        "--max-image-size", "2GB", "--timeout", "270s", IMAGE,
    ]  # fmt: skip
    env = call["env"]
    # The Java index is downloaded into the cache folder the other Trivy runs share, and reused:
    # nothing tells Trivy to skip it and nothing points it at another folder.
    assert "--skip-java-db-update" not in call["cmd"] and "--cache-dir" not in call["cmd"]
    assert env["TRIVY_CACHE_DIR"] == str(Path(get_settings().data_dir) / "trivy")
    assert env["GOMEMLIMIT"] == "1000MiB"
    assert call["timeout"] == images.TIMEOUT == 300 and images.MAX_IMAGE_SIZE == "2GB"
    assert row["state"] == "scanned" and row["deep"] is True


def test_a_newer_tag_is_read_for_its_holes_only(trivy: FakeTrivy, tmp_path: Path) -> None:
    images.scan_image(IMAGE, tmp_path, images.HOLES)
    assert trivy.calls[0]["cmd"] == [
        "/usr/local/bin/trivy", "image", "--image-src", "remote", "--scanners", "vuln",
        "--pkg-types", "os,library", "--ignore-unfixed", "--format", "json", "--quiet",
        "--list-all-pkgs=false", "--parallel", "2", "--disable-telemetry",
        "--skip-version-check", "--max-image-size", "2GB", "--timeout", "270s", IMAGE,
    ]  # fmt: skip


def test_library_holes_are_grouped_per_package_under_the_images_one_issue(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    scan = _scan(tmp_path)
    (row,) = scan.data["images"]
    assert (row["packages"], row["libraries"], row["advisories"]) == (5, 4, 6)
    assert row["counts"] == {"critical": 1, "high": 3, "medium": 1, "low": 1}
    # Exploited first, then severity, then how many. left-pad has no fix: left out. The two
    # copies of semver are two packages, each with its own version and place.
    assert [(p["name"], p["version"], p.get("kind", "")) for p in row["top"]] == [
        ("org.apache.logging.log4j:log4j-core", "2.14.1", "Java"),
        ("semver", "7.5.0", "Node.js"),
        ("openssl", "3.0.11-1", ""),
        ("semver", "5.7.1", "Node.js"),
        ("golang.org/x/net", "v0.7.0", "Go program"),
    ]
    semver = row["top"][1]
    assert semver["advisories"] == 2 and semver["fixed_version"] == "7.5.2"
    assert semver["path"] == "usr/local/lib/node_modules/npm/node_modules/semver/package.json"
    assert row["top"][4]["path"] == "usr/local/bin/gosu"  # a Go program: the program itself
    assert "path" not in row["top"][2] and "kind" not in row["top"][2]  # a system package

    (holes,) = [f for f in scan.findings if f.check_id == "code.image.holes"]
    assert resolve(holes.check_id, "code").code == "SF-CLD-911"
    assert holes.location == "me/shop/Dockerfile#base-image"
    assert holes.severity == Severity.critical  # log4j is being exploited
    assert holes.title == f"{IMAGE}: 5 packages with known holes (Dockerfile)"
    assert "in 5 packages, 4 of them libraries baked into the image." in holes.summary
    assert holes.evidence["libraries"] == 4 and holes.evidence["image"] == IMAGE
    assert holes.evidence["worst"][0] == {
        "name": "org.apache.logging.log4j:log4j-core",
        "version": "2.14.1",
        "fixed_version": "2.15.0, 2.3.1, 2.12.2",
        "severity": "critical",
        "advisories": 1,
        "kind": "Java",
        "path": "opt/app/lib/log4j-core-2.14.1.jar",
    }


def test_a_key_is_its_kind_and_its_place_and_never_its_value(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    assert VALUE in json.dumps(DEEP_REPORT)  # the sample does hold it
    scan = _scan(tmp_path)
    (row,) = scan.data["images"]
    assert row["keys"]["count"] == 4 and row["keys"]["severity"] == "critical"
    assert row["keys"]["places"] == [
        {
            "kind": "Secret in ENV or a build argument",
            "rule": "DS-0031",
            "file": "image settings",
            "line": 0,
            "name": "DEPLOY_TOKEN",
        },
        {
            "kind": "GitHub Personal Access Token",
            "rule": "github-pat",
            "file": "image settings",
            "line": 0,
        },
        # Listed twice by Trivy: one place.
        {
            "kind": "Asymmetric Private Key",
            "rule": "private-key",
            "file": "/app/deploy/id_rsa",
            "line": 1,
        },
        {
            "kind": "Slack Webhook",
            "rule": "slack-web-hook",
            "file": "/app/config/settings.py",
            "line": 12,
        },
    ]
    (keys,) = [f for f in scan.findings if f.check_id == "code.image.keys"]
    assert resolve(keys.check_id, "code").code == "SF-CLD-912"
    assert keys.severity == Severity.critical
    assert keys.title == f"{IMAGE}: 4 keys inside the image (Dockerfile)"
    assert keys.location == "me/shop/Dockerfile#base-image-keys"
    assert "Asymmetric Private Key in /app/deploy/id_rsa:1" in keys.summary
    assert "Secret in ENV or a build argument in image settings (DEPLOY_TOKEN)" in keys.summary
    assert keys.evidence["places_count"] == 4 and keys.evidence["file"] == "Dockerfile"
    # Nothing that is stored or shown holds the value: not the rows, not any issue.
    kept = json.dumps(scan.data) + "".join(f.model_dump_json() for f in scan.findings)
    assert VALUE not in kept and "BEGIN RSA" not in kept and "created_by" not in kept
    assert scan.status and VALUE not in scan.status + scan.images_status


def test_keys_of_no_one_service_are_medium_and_many_places_are_capped() -> None:
    weak = {"RuleID": "slack-web-hook", "Severity": "MEDIUM", "Title": "Slack Webhook"}
    report = {
        "ArtifactName": IMAGE,
        "Results": [
            {"Target": f"/srv/{n}.env", "Class": "secret", "Secrets": [weak | {"StartLine": n}]}
            for n in range(1, 31)
        ],
    }
    keys = image_deep.read(report)["keys"]
    assert (keys["count"], keys["severity"], len(keys["places"])) == (30, "medium", 20)
    row = {"image": IMAGE, "file": "Dockerfile", "line": 1, "stage": "final stage", "keys": keys}
    found = image_deep.keys_finding(row, REPO, SHA)
    assert found.severity == Severity.medium and found.evidence["places_count"] == 30
    assert found.summary.endswith("; and 25 more.")
    assert image_deep.read({"ArtifactName": IMAGE, "Results": []}) == {}


def test_settings_faults_get_the_right_code_and_never_double_the_dockerfile_checks(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    # This Dockerfile has no USER and no HEALTHCHECK: its own checks say so.
    _write(tmp_path / "repo", "Dockerfile", f"FROM {IMAGE}\nCMD ['run']\n")
    scan = cloud_setup.scan(tmp_path / "repo", REPO, SHA, [], [], [], tmp_path, True)
    (row,) = scan.data["images"]
    # Root and no health check in the image's settings are those same two checks: named on the
    # row with the codes they share, and no second issue.
    assert row["settings"]["same"] == ["no_healthcheck", "root"]
    assert [resolve(f"code.container.{k}", "code").code for k in row["settings"]["same"]] == [
        "SF-CLD-905",
        "SF-CLD-902",
    ]
    ids = sorted(f.check_id for f in scan.findings)
    assert ids == [
        "code.container.no_healthcheck",
        "code.container.root",
        "code.image.holes",
        "code.image.keys",
        "code.image.setup",
    ]
    # The open SSH port is no Dockerfile check of ours: its own code. ADD instead of COPY is
    # how someone else wrote their Dockerfile, and a passed rule is no fault: neither is listed.
    assert row["settings"]["faults"] == [
        {
            "rule": "DS-0004",
            "title": "Port 22 exposed",
            "severity": "medium",
            "link": "https://avd.aquasec.com/misconfig/ds-0004",
        }
    ]
    (setup,) = [f for f in scan.findings if f.check_id == "code.image.setup"]
    assert resolve(setup.check_id, "code").code == "SF-CLD-913"
    assert setup.severity == Severity.medium
    assert setup.title == f"{IMAGE}: 1 risky setting in the image (Dockerfile)"
    assert setup.summary.endswith("which was built with: Port 22 exposed.")
    assert setup.evidence["faults"][0]["rule"] == "DS-0004"


def test_older_rule_ids_and_trivys_own_rating_are_read_the_same() -> None:
    def fault(rule: str, severity: str, status: str = "FAIL") -> dict[str, Any]:
        return {"ID": rule, "Title": rule, "Severity": severity, "Status": status}

    report = {
        "ArtifactName": IMAGE,
        "Results": [
            {
                "Target": IMAGE,
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    fault("DS002", "HIGH"),  # the id from before Trivy added the dash
                    fault("DS-0010", "CRITICAL"),  # sudo: a Dockerfile rule is medium at most
                    fault("DS-0010", "CRITICAL"),  # twice: once
                    fault("DS-0001", "MEDIUM"),  # the latest tag: the Dockerfile check's job
                    fault("DS-0029", "HIGH"),  # apt-get without --no-install-recommends: style
                    fault("KSV-0001", "HIGH"),  # not a Dockerfile rule
                ],
            }
        ],
    }
    settings = image_deep.read(report)["settings"]
    assert settings["same"] == ["root"]
    assert [(f["rule"], f["severity"]) for f in settings["faults"]] == [("DS-0010", "medium")]


def test_a_deep_read_out_of_time_falls_back_to_the_plain_one(
    trivy: FakeTrivy, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = trivy.__call__

    def slow_when_deep(cmd: list[str], **kw: Any) -> Any:
        trivy.timeout = "--image-config-scanners" in cmd
        return real(cmd, **kw)

    monkeypatch.setattr(images.subprocess, "run", slow_when_deep)
    scan = _scan(tmp_path)
    assert [("--image-config-scanners" in c["cmd"]) for c in trivy.calls] == [True, False]
    assert trivy.calls[1]["cmd"] == TODAY
    (row,) = scan.data["images"]
    assert row["state"] == "scanned" and row["deep"] is False
    assert "5 minutes" in row["deep_failed"]
    assert "keys" not in row and {f.check_id for f in scan.findings} == {"code.image.holes"}
    # The deep part wasn't read, so what only it can see stays open; the holes were read.
    assert scan.keep_open("code.image.keys", {"file": "Dockerfile"})
    assert scan.keep_open("code.image.setup", {"file": "Dockerfile"})
    assert not scan.keep_open("code.image.holes", {"file": "Dockerfile"})
    # Both reads failing is a failed row, as before.
    monkeypatch.setattr(images.subprocess, "run", trivy)
    trivy.timeout = True
    failed = images.scan_image(IMAGE, tmp_path, images.DEEP)
    assert failed["state"] == "failed" and "5 minutes" in failed["reason"]


def test_a_registry_that_says_no_is_not_asked_twice(trivy: FakeTrivy, tmp_path: Path) -> None:
    trivy.code, trivy.stderr = 1, "FATAL ... MANIFEST_UNKNOWN: manifest unknown"
    row = images.scan_image(IMAGE, tmp_path, images.DEEP)
    assert row["state"] == "failed" and len(trivy.calls) == 1 and "deep_failed" not in row


def test_trivy_stopped_from_outside_says_so_and_the_plain_read_is_tried(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    trivy.code = -9
    row = images.scan_image(IMAGE, tmp_path, images.DEEP)
    assert len(trivy.calls) == 2 and row["state"] == "failed"
    assert "out of memory" in row["reason"] and "out of memory" in row["deep_failed"]


def test_with_the_switch_off_key_and_setting_issues_stay_open(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    off = _scan(tmp_path, deep=False)
    assert off.keep_open("code.image.keys", {"file": "Dockerfile"})
    assert off.keep_open("code.image.setup", {"file": "Dockerfile"})
    assert not off.keep_open("code.image.holes", {"file": "Dockerfile"})
    on = _scan(tmp_path)
    assert not on.keep_open("code.image.keys", {"file": "Dockerfile"})
    assert not on.keep_open("code.image.setup", {"file": "Dockerfile"})


def test_what_the_reads_cost_is_recorded(
    trivy: FakeTrivy, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    peaks = iter([200_000, 200_000, 640_000, 640_000])  # KB, before and after: scan, then read
    monkeypatch.setattr(images, "children_peak_kb", lambda: next(peaks))
    scan = _scan(tmp_path)
    (row,) = scan.data["images"]
    assert row["cost"]["seconds"] >= 0 and row["cost"]["peak_mb"] == 625
    reads = scan.data["image_reads"]
    assert reads["deep"] is True and reads["seconds"] >= 0 and reads["peak_mb"] == 625
    assert scan.images_status.startswith("ran: 1 read with libraries, keys and settings, ")
    assert scan.images_status.endswith(" s, Trivy's peak memory 625 MB")
    # A read that didn't raise the worker's high mark only says what it stayed under; where the
    # system gives no number, there is none.
    monkeypatch.setattr(images, "children_peak_kb", lambda: 512_000)
    assert images.cost(0.0, 512_000)["peak_mb_under"] == 500
    monkeypatch.setattr(images, "children_peak_kb", lambda: None)
    assert set(images.cost(0.0, None)) == {"seconds"}
    # No image, no note.
    _write(tmp_path / "bare", "Dockerfile", "FROM scratch\nCOPY app /app\n")
    bare = cloud_setup.scan(tmp_path / "bare", REPO, SHA, [], [], [], tmp_path, True)
    assert bare.images_status == "" and "image_reads" not in bare.data


def test_a_public_signing_key_fingerprint_in_env_is_no_key() -> None:
    """python, node and nginx images keep GPG_KEY (a public fingerprint) in ENV."""

    def env(name: str) -> dict[str, Any]:
        return {
            "ID": "DS-0031",
            "Status": "FAIL",
            "Message": f'Possible exposure of secret env "{name}" in ENV',
        }

    def report(*names: str) -> dict[str, Any]:
        config = {"Target": IMAGE, "Class": "config", "Misconfigurations": [env(n) for n in names]}
        return {"ArtifactName": IMAGE, "Results": [config]}

    assert image_deep.read(report("GPG_KEY", "NGINX_GPGKEYS", "NODE_PUBLIC_KEY")) == {}
    keys = image_deep.read(report("GPG_KEY", "DEPLOY_TOKEN", "API_KEY"))["keys"]
    assert [p["name"] for p in keys["places"]] == ["DEPLOY_TOKEN", "API_KEY"]
