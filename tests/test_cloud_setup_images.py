"""Tests for base image holes in the code scan. No image is ever downloaded: Trivy is a fake that
records how it was called and answers with a canned JSON report. Covered: which image names are
asked for (the allow-list of public registries; local-looking names, other registries, ports and
unfilled build arguments are refused before any request), the exact command (the registry only,
never a Docker socket; no login; size and time caps), that Trivy's download folder is deleted
also when it fails, the grouping per image and per package, the one issue per Dockerfile, the cap
and time budget on images per scan (what ships first, one tag per repository, the rest counted
and said in the scan notes), and that an image that wasn't read closes nothing.

Uses: worker.jobs.cloud_setup (images), core.codes, core.findings, core.scan_notes.
Used by: pytest.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from core import scan_notes
from core.codes import resolve
from core.config import get_settings
from core.findings import Severity
from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import images

REPO, SHA = "me/shop", "abc123def4567890"
REAL_RUN = images.run_trivy  # read at import, before conftest's fixture swaps it


def _vuln(pkg: str, ref: str, severity: str, fixed: str = "1.2.3-1", **more: Any) -> dict:
    return {
        "VulnerabilityID": ref,
        "PkgName": pkg,
        "InstalledVersion": "1.0.0-1",
        "FixedVersion": fixed,
        "Severity": severity,
        "Title": f"{pkg}: something bad",
        "PrimaryURL": f"https://avd.aquasec.com/nvd/{ref.lower()}",
        **more,
    }


REPORT = {
    "SchemaVersion": 2,
    "ArtifactName": "docker.io/library/node:20-bookworm",
    "ArtifactType": "container_image",
    "Metadata": {"OS": {"Family": "debian", "Name": "12.5"}},
    "Results": [
        {
            "Target": "docker.io/library/node:20-bookworm (debian 12.5)",
            "Class": "os-pkgs",
            "Type": "debian",
            "Vulnerabilities": [
                _vuln("openssl", "CVE-2024-0001", "HIGH"),
                _vuln("openssl", "CVE-2024-0002", "MEDIUM", fixed="1.2.4-1"),
                _vuln("openssl", "CVE-2024-0001", "HIGH"),  # listed twice: counted once
                _vuln("zlib1g", "CVE-2023-0003", "CRITICAL"),
                _vuln("libc6", "CVE-2024-0004", "LOW"),
                _vuln("bash", "CVE-2024-0005", "HIGH", fixed=""),  # no fix yet: not counted
                _vuln("curl", "CVE-2024-0006", "MEDIUM"),
            ],
        }
    ],
}


class FakeTrivy:
    """Stands in for subprocess.run inside images.py."""

    def __init__(self, report: dict | None = None, code: int = 0, stderr: str = "") -> None:
        self.report, self.code, self.stderr = report if report is not None else REPORT, code, stderr
        self.calls: list[dict[str, Any]] = []
        self.timeout = False

    def __call__(self, cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        box = Path(kw["cwd"])
        (box / "tmp" / "layer.tar").write_text("downloaded", encoding="utf-8")
        self.calls.append({"cmd": cmd, "env": kw["env"], "box": box, "timeout": kw["timeout"]})
        if self.timeout:
            raise subprocess.TimeoutExpired(cmd, kw["timeout"])
        return subprocess.CompletedProcess(cmd, self.code, json.dumps(self.report), self.stderr)


@pytest.fixture
def trivy(monkeypatch: pytest.MonkeyPatch) -> FakeTrivy:
    fake = FakeTrivy()
    monkeypatch.setattr(images, "run_trivy", REAL_RUN)  # conftest turns it off for every test
    monkeypatch.setattr(images.shutil, "which", lambda name: f"/usr/local/bin/{name}")
    monkeypatch.setattr(images.subprocess, "run", fake)
    monkeypatch.setattr(images, "exploited_cves", lambda cves: {"CVE-2024-0006"} & set(cves))
    monkeypatch.setenv("DOCKER_AUTH_CONFIG", "a-registry-login")
    monkeypatch.setenv("TRIVY_PASSWORD", "a-registry-password")
    return fake


@pytest.mark.parametrize(
    ("image", "full", "shown"),
    [
        ("node:20-bookworm", "docker.io/library/node:20-bookworm", "node:20-bookworm"),
        ("python", "docker.io/library/python:latest", "python"),
        ("oven/bun:1.1", "docker.io/oven/bun:1.1", "oven/bun:1.1"),
        ("docker.io/library/nginx:1.27", "docker.io/library/nginx:1.27", "nginx:1.27"),
        # An official image written with its registry: the same image as the bare name.
        ("docker.io/ruby:3.3-slim", "docker.io/library/ruby:3.3-slim", "ruby:3.3-slim"),
        ("index.docker.io/node:22", "docker.io/library/node:22", "node:22"),
        ("docker.io/oven/bun:1.1", "docker.io/oven/bun:1.1", "oven/bun:1.1"),
        ("ghcr.io/owner/app:v2", "ghcr.io/owner/app:v2", "ghcr.io/owner/app:v2"),
        (
            "gcr.io/distroless/static-debian12:nonroot",
            "gcr.io/distroless/static-debian12:nonroot",
            "gcr.io/distroless/static-debian12:nonroot",
        ),
        (
            "mcr.microsoft.com/dotnet/aspnet:8.0",
            "mcr.microsoft.com/dotnet/aspnet:8.0",
            "mcr.microsoft.com/dotnet/aspnet:8.0",
        ),
        ("public.ecr.aws/lambda/python:3.12", "public.ecr.aws/lambda/python:3.12", None),
        ("quay.io/keycloak/keycloak:26.0", "quay.io/keycloak/keycloak:26.0", None),
        (
            "alpine@sha256:" + "a" * 64,
            "docker.io/library/alpine@sha256:" + "a" * 64,
            "alpine@sha256:aaaaaaaaaaaa",
        ),
    ],
)
def test_public_images_are_named_in_full(image: str, full: str, shown: str | None) -> None:
    ref = images.parse_ref(image)
    assert ref.full == full
    assert ref.shown == (shown if shown is not None else image)


@pytest.mark.parametrize(
    ("image", "why"),
    [
        ("", images.NO_DEFAULT),
        ("api-base", images.LOCAL_NAME),
        ("shop_api:dev", images.LOCAL_NAME),
        ("registry.internal.example/team/app:1", images.NOT_PUBLIC),
        ("localhost/app:1", images.NOT_PUBLIC),
        ("localhost:5000/app:1", images.NOT_PUBLIC),
        ("10.0.0.5:5000/app", images.NOT_PUBLIC),
        ("123456789012.dkr.ecr.eu-west-1.amazonaws.com/app:1", images.NOT_PUBLIC),
        ("ghcr.io:443/owner/app", images.NOT_PUBLIC),
        ("eu.gcr.io/project/app", images.NOT_PUBLIC),
        ("a/b/c:1", images.NOT_AN_IMAGE),
        ("docker.io/a/b/c:1", images.NOT_AN_IMAGE),
        ("docker.io/--config=x", images.NOT_AN_IMAGE),
        ("owner/--config=x", images.NOT_AN_IMAGE),
        ("ghcr.io/Owner/App", images.NOT_AN_IMAGE),
        ("node:bad tag", images.NOT_AN_IMAGE),
        ("node@sha256:short", images.NOT_AN_IMAGE),
    ],
)
def test_other_names_are_refused_before_any_request(
    image: str, why: str, trivy: FakeTrivy, tmp_path: Path
) -> None:
    with pytest.raises(images.Refused, match=why[:30]):
        images.parse_ref(image)
    row = images.scan_image(image, tmp_path)
    assert row["state"] == "refused" and row["reason"] == why
    assert trivy.calls == []


def test_the_command_reads_the_registry_only_with_no_login(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    row = images.scan_image("node:20-bookworm", tmp_path)
    cache = str(Path(get_settings().data_dir) / "trivy")
    (call,) = trivy.calls
    assert call["cmd"] == [
        "/usr/local/bin/trivy", "image", "--image-src", "remote", "--scanners", "vuln",
        "--pkg-types", "os", "--ignore-unfixed", "--format", "json", "--quiet",
        "--skip-java-db-update", "--disable-telemetry", "--skip-version-check",
        "--max-image-size", "2GB", "--timeout", "270s", "docker.io/library/node:20-bookworm",
    ]  # fmt: skip
    env = call["env"]
    # The database is the one the server audit keeps; nothing else of the worker's reaches Trivy.
    assert env["TRIVY_CACHE_DIR"] == cache
    assert "DOCKER_AUTH_CONFIG" not in env and "TRIVY_PASSWORD" not in env
    assert Path(env["HOME"]) == call["box"] and Path(env["TMPDIR"]) == call["box"] / "tmp"
    assert call["timeout"] == images.TIMEOUT
    # What it downloaded is gone.
    assert not call["box"].exists() and list(tmp_path.glob("image-*")) == []
    assert row["state"] == "scanned"


def test_one_row_per_image_with_its_packages_worst_first(trivy: FakeTrivy, tmp_path: Path) -> None:
    row = images.scan_image("node:20-bookworm", tmp_path)
    assert (row["image"], row["registry"], row["tag"]) == (
        "node:20-bookworm",
        "docker.io",
        "20-bookworm",
    )
    assert row["os"] == "debian 12.5" and row["end_of_life"] is False
    assert (row["packages"], row["advisories"], row["exploited"]) == (4, 5, 1)
    assert row["counts"] == {"critical": 1, "high": 1, "medium": 2, "low": 1}
    assert row["severity"] == "critical"
    # Exploited first, then the worst severity, then how many. bash has no fix: left out.
    assert [p["name"] for p in row["top"]] == ["curl", "zlib1g", "openssl", "libc6"]
    openssl = row["top"][2]
    assert (openssl["advisories"], openssl["severity"], openssl["version"]) == (
        2,
        "high",
        "1.0.0-1",
    )
    # Two holes with different fixes: no single version is claimed for the package.
    assert openssl["fixed_version"] == "" and row["top"][1]["fixed_version"] == "1.2.3-1"
    assert [a["id"] for a in openssl["top"]] == ["CVE-2024-0001", "CVE-2024-0002"]
    assert row["top"][0]["top"][0]["exploited"] is True


@pytest.mark.parametrize(
    ("stderr", "says"),
    [
        ("FATAL ... UNAUTHORIZED: authentication required", "no public image"),
        ("FATAL ... MANIFEST_UNKNOWN: manifest unknown", "no public image"),
        (
            "FATAL image scan error: uncompressed image size 3GB exceeds maximum allowed size 2GB",
            "over 2GB",
        ),
        ("FATAL ... TOOMANYREQUESTS: You have reached your pull rate limit", "limiting downloads"),
        ("FATAL something else entirely", "something else entirely"),
    ],
)
def test_a_failed_read_says_why_and_cleans_up(
    trivy: FakeTrivy, tmp_path: Path, stderr: str, says: str
) -> None:
    trivy.code, trivy.stderr = 1, stderr
    row = images.scan_image("node:20-bookworm", tmp_path)
    assert row["state"] == "failed" and says in row["reason"]
    assert not trivy.calls[0]["box"].exists()


def test_a_read_that_takes_too_long_is_stopped_and_cleaned_up(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    trivy.timeout = True
    row = images.scan_image("node:20-bookworm", tmp_path)
    assert row["state"] == "failed" and "5 minutes" in row["reason"]
    assert not trivy.calls[0]["box"].exists()


def test_trivy_not_installed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(images, "run_trivy", REAL_RUN)
    monkeypatch.setattr(images.shutil, "which", lambda _: None)
    row = images.scan_image("node:20-bookworm", tmp_path)
    assert row["state"] == "failed" and "isn't installed" in row["reason"]


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


SAFE = "\nUSER app\nHEALTHCHECK CMD true\n"


def test_one_issue_per_dockerfile_for_the_image_that_ships(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    _write(
        repo,
        "Dockerfile",
        "ARG NODE=20-bookworm\nFROM golang:1.23 AS build\n"
        "FROM node:${NODE} AS base\nFROM base" + SAFE,
    )
    _write(repo, "worker/Dockerfile", "FROM node:20-bookworm" + SAFE)
    scan = cloud_setup.scan(repo, REPO, SHA, [], [], [], tmp_path)
    # The build stage's image doesn't ship, and the same image is read once for both files.
    assert [c["cmd"][-1] for c in trivy.calls] == ["docker.io/library/node:20-bookworm"]
    first, second = scan.findings
    assert first.check_id == second.check_id == "code.image.holes"
    assert resolve(first.check_id, "code").code == "SF-CLD-911"
    assert first.location == "me/shop/Dockerfile#base-image"
    assert second.location == "me/shop/worker/Dockerfile#base-image"
    assert first.severity == Severity.critical  # one is being exploited
    assert first.title == "node:20-bookworm: 4 packages with known holes (Dockerfile)"
    assert "final stage, built on stage base" in first.summary
    assert "5 holes that already have a fix (1 critical, 1 high, 2 medium, 1 low)" in first.summary
    assert "1 of them is being exploited" in first.summary
    assert first.evidence["line"] == 3 and first.evidence["known_exploited"] == 1
    assert [p["name"] for p in first.evidence["worst"]] == ["curl", "zlib1g", "openssl", "libc6"]
    rows = scan.data["images"]
    assert [(r["file"], r["state"], r["stage"]) for r in rows] == [
        ("Dockerfile", "scanned", "final stage, built on stage base"),
        ("worker/Dockerfile", "scanned", "final stage"),
    ]
    assert scan.status == "ran: 2 files, 2 found, 2 of 2 base images read"
    assert not (tmp_path / "images").exists() or list((tmp_path / "images").iterdir()) == []


def test_severity_follows_the_worst_hole(trivy: FakeTrivy, tmp_path: Path) -> None:
    trivy.report = {"Results": [{"Vulnerabilities": [_vuln("openssl", "CVE-2024-0001", "HIGH")]}]}
    _write(tmp_path / "repo", "Dockerfile", "FROM alpine:3.20" + SAFE)
    (found,) = cloud_setup.scan(tmp_path / "repo", REPO, SHA, [], [], [], tmp_path).findings
    assert found.severity == Severity.medium
    assert found.title == "alpine:3.20: 1 package with known holes (Dockerfile)"
    assert "1 hole that already has a fix (1 high), in 1 package." in found.summary
    trivy.report = {"Results": [{"Vulnerabilities": [_vuln("openssl", "CVE-2024-0001", "LOW")]}]}
    (found,) = cloud_setup.scan(tmp_path / "repo", REPO, SHA, [], [], [], tmp_path).findings
    assert found.severity == Severity.info


def test_an_image_with_no_holes_is_a_row_and_no_issue(trivy: FakeTrivy, tmp_path: Path) -> None:
    trivy.report = {"Metadata": {"OS": {"Family": "alpine", "Name": "3.20.3"}}, "Results": []}
    _write(tmp_path / "repo", "Dockerfile", "FROM alpine:3.20" + SAFE)
    scan = cloud_setup.scan(tmp_path / "repo", REPO, SHA, [], [], [], tmp_path)
    assert scan.findings == []
    (row,) = scan.data["images"]
    assert (row["state"], row["packages"], row["os"], row["severity"]) == (
        "scanned",
        0,
        "alpine 3.20.3",
        "",
    )
    assert not scan.keep_open("code.image.holes", {"file": "Dockerfile"})


def test_an_image_that_wasnt_read_closes_nothing(trivy: FakeTrivy, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo, "Dockerfile", "FROM registry.internal.example/base:1" + SAFE)
    _write(repo, "api/Dockerfile", "ARG BASE\nFROM $BASE" + SAFE)
    _write(
        repo, "tiny/Dockerfile", "FROM scratch\nCOPY app /app\nUSER 1000\nHEALTHCHECK CMD true\n"
    )
    scan = cloud_setup.scan(repo, REPO, SHA, [], [], [], tmp_path)
    assert trivy.calls == [] and scan.findings == []
    assert [(r["file"], r["image"], r["state"], r["reason"]) for r in scan.data["images"]] == [
        ("Dockerfile", "registry.internal.example/base:1", "refused", images.NOT_PUBLIC),
        ("api/Dockerfile", "$BASE", "refused", images.NO_DEFAULT),
    ]
    assert scan.keep_open("code.image.holes", {"file": "Dockerfile"})
    assert scan.keep_open("code.image.holes", {"file": "api/Dockerfile"})
    # FROM scratch has no base image: nothing to read, nothing held open.
    assert not scan.keep_open("code.image.holes", {"file": "tiny/Dockerfile"})


def test_only_a_few_images_are_read_per_scan_and_the_rest_are_counted(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    names = ["alpine:3.20", "debian:12", "ubuntu:24.04", "nginx:1.27", "redis:7.4", "mongo:7.0"]
    for n, image in enumerate([*names, "postgres:17"]):
        _write(repo, f"s{n}/Dockerfile", f"FROM {image}" + SAFE)
    scan = cloud_setup.scan(repo, REPO, SHA, [], [], [], tmp_path)
    assert len(trivy.calls) == images.MAX_IMAGES == 5
    states = [r["state"] for r in scan.data["images"]]
    assert states == ["scanned"] * 5 + ["skipped"] * 2
    assert scan.data["images"][6]["reason"] == images.TOO_MANY
    assert scan.keep_open("code.image.holes", {"file": "s6/Dockerfile"})
    # Never silently: counted and named in the result, the scanners line and the scan notes.
    why = "at most 5 are read a scan"
    assert scan.data["images_left_out"] == {
        "count": 2,
        "images": ["mongo:7.0", "postgres:17"],
        "why": why,
    }
    assert scan.status.endswith(f"5 of 7 base images read (2 more images not read: {why})")
    assert scan_notes.code_scan_notes({"setup": scan.data}) == [
        "2 images (mongo:7.0, postgres:17) named in the Dockerfiles and compose files were not "
        f"read for known holes: {why}."
    ]


def test_one_tag_per_repository_is_read(trivy: FakeTrivy, tmp_path: Path) -> None:
    """A second tag of an image already read takes no read of its own and is not counted as
    left out: its repository was read."""
    repo = tmp_path / "repo"
    _write(repo, "Dockerfile", "FROM node:20-bookworm" + SAFE)
    _write(repo, "worker/Dockerfile", "FROM node:20-slim" + SAFE)
    scan = cloud_setup.scan(repo, REPO, SHA, [], [], [], tmp_path)
    assert [c["cmd"][-1] for c in trivy.calls] == ["docker.io/library/node:20-bookworm"]
    second = scan.data["images"][1]
    assert second["state"] == "skipped"
    assert second["reason"] == images.SAME_REPO.format(image="node:20-bookworm")
    assert "images_left_out" not in scan.data
    assert scan.keep_open("code.image.holes", {"file": "worker/Dockerfile"})


SHIPPED_STACK = """services:
  web:
    image: nginx:1.28.0-alpine
  app:
    image: shop:latest
  cache:
    image: redis:7.4.4-alpine
  db:
    image: mongo:4.4.29
  queue:
    image: rabbitmq:4.1
"""


def test_what_ships_is_read_before_development_files(trivy: FakeTrivy, tmp_path: Path) -> None:
    """The services a production compose file runs come before a development Dockerfile's base:
    the database's image (Juice Shop's mongo, its fifth image) is read, the dev base is left
    out. A local image name is refused before any request and takes no read."""
    repo = tmp_path / "repo"
    _write(repo, "Dockerfile", "FROM node:20-bookworm" + SAFE)
    _write(repo, "tools/Dockerfile.dev", "FROM python:3.12" + SAFE)
    _write(repo, "infrastructure/docker-compose.yml", SHIPPED_STACK)
    scan = cloud_setup.scan(repo, REPO, SHA, [], [], [], tmp_path)
    asked = [c["cmd"][-1].removeprefix("docker.io/library/") for c in trivy.calls]
    assert asked == [
        "node:20-bookworm",
        "nginx:1.28.0-alpine",
        "redis:7.4.4-alpine",
        "mongo:4.4.29",
        "rabbitmq:4.1",
    ]
    by_image = {r["image"]: r for r in scan.data["images"]}
    assert by_image["shop:latest"]["state"] == "refused"
    assert by_image["python:3.12"]["reason"] == images.TOO_MANY
    assert scan.data["images_left_out"]["images"] == ["python:3.12"]


def test_the_time_for_image_reads_is_bounded(
    trivy: FakeTrivy, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(images, "BUDGET", 0)
    _write(tmp_path / "repo", "Dockerfile", "FROM node:20-bookworm" + SAFE)
    scan = cloud_setup.scan(tmp_path / "repo", REPO, SHA, [], [], [], tmp_path)
    assert trivy.calls == []
    (row,) = scan.data["images"]
    assert (row["state"], row["reason"]) == ("skipped", images.TIME_UP)
    assert scan.data["images_left_out"]["why"].endswith("for image reads ran out")
    assert scan.keep_open("code.image.holes", {"file": "Dockerfile"})


COMPOSE = """services:
  app:
    build: .
    image: shop:latest
  cache:
    image: redis:7.4.4-alpine
  db:
    image: mongo:4.4.29
  proxy:
    image: ${PROXY_IMAGE}
"""


def test_images_a_compose_file_runs_are_read_after_the_dockerfiles(
    trivy: FakeTrivy, tmp_path: Path
) -> None:
    """A service's image: is read like a base image, within the same cap; one the file builds
    itself, or one named by a variable, is not."""
    repo = tmp_path / "repo"
    _write(repo, "Dockerfile", "FROM node:20-bookworm" + SAFE)
    _write(repo, "infra/docker-compose.yml", COMPOSE)
    scan = cloud_setup.scan(repo, REPO, SHA, [], [], [], tmp_path)
    asked = [c["cmd"][-1] for c in trivy.calls]
    assert asked == [
        "docker.io/library/node:20-bookworm",
        "docker.io/library/redis:7.4.4-alpine",
        "docker.io/library/mongo:4.4.29",
    ]
    rows = [(r["file"], r["image"], r["stage"], r["line"]) for r in scan.data["images"]]
    assert rows[1:] == [
        ("infra/docker-compose.yml", "redis:7.4.4-alpine", "service cache", 6),
        ("infra/docker-compose.yml", "mongo:4.4.29", "service db", 8),
    ]
    mongo = next(f for f in scan.findings if f.evidence.get("image") == "mongo:4.4.29")
    assert mongo.location == "me/shop/infra/docker-compose.yml#image-db"
    assert mongo.summary.startswith("The service db in infra/docker-compose.yml runs mongo:4.4.29")
    assert scan.status.endswith("3 of 3 images read")
