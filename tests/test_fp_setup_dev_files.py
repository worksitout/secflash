"""Compose files and Dockerfiles that are for local development or tests only keep their issues
at weak confidence: by path, by their own first comment, a helper-only compose file away from the
repo root, a mail catcher among the services, a compose file that builds only a development
Dockerfile, a Dockerfile only a development compose file builds. Each has its twin that must
stay strong: the same file at the root, with a build, in a deploy folder, named for production.
Sample shapes written here.

Uses: worker.jobs.cloud_setup (dev_files, images), core.confidence. Used by: `pytest`.
"""

from pathlib import Path
from typing import Any

import pytest

from core.confidence import STRONG, WEAK, assess
from core.findings import Category, FindingIn, Severity
from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import dev_files, images

REPO, SHA = "me/shop", "a" * 40
CACHE = "services:\n  redis:\n    image: redis:latest\n    ports:\n      - '6379:6379'\n"
MAIL = "services:\n  mail:\n    image: 'mailhog/mailhog:latest'\n    ports:\n      - '8025:8025'\n"
DB = (
    "services:\n  postgres:\n    image: postgres:18\n    ports:\n      - '5450:5432'\n"
    "  ready:\n    image: postgres\n"
)
APP = "services:\n  web:\n    build: .\n    ports:\n      - '80:80'\n" + CACHE.split("\n", 1)[1]
SAYS = (
    "# This is a Docker Compose configuration\n# intended for development purposes only\n"
    "services:\n  db:\n    image: mysql\n    ports:\n      - '3306:3306'\n"
    "  app:\n    build:\n      context: .\n      dockerfile: ./box/Dockerfile\n"
)
DOCKERFILE = 'FROM php:8.3-apache\nRUN make\nCMD ["apache2-foreground"]\n'


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")


def _scan(root: Path, files: dict[str, str], found: list[FindingIn] | None = None) -> Any:
    _write(root, files)
    work = root / "work"
    work.mkdir(exist_ok=True)
    return cloud_setup.scan(root, REPO, SHA, [], ["work"], found if found is not None else [], work)


def _levels(findings: list[FindingIn]) -> dict[tuple[str, str], int]:
    return {
        (f.evidence["file"], f.check_id): assess(f.check_id, f.severity, f.evidence).level
        for f in findings
    }


@pytest.fixture(autouse=True)
def no_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    off = {"state": "failed", "reason": "off"}
    monkeypatch.setattr(images, "scan_image", lambda image, _: {"image": image, **off})


@pytest.mark.parametrize(
    ("rel", "text", "why"),
    [
        ("apps/api/docker-compose.yaml", CACHE, dev_files.HELPERS),
        ("packages/db/docker-compose.yml", DB, dev_files.HELPERS),
        ("packages/emails/docker-compose.yml", MAIL, dev_files.MAIL),
        ("docker-compose.yml", APP + MAIL.split("\n", 1)[1], dev_files.MAIL),
        ("docker-compose.yml", SAYS, dev_files.SAYS_SO),
        ("dev/docker-compose.yml", APP, dev_files.PATH),
        ("compose.dev.yaml", APP, dev_files.PATH),
        ("stack/docker-compose-dev.yml", APP, dev_files.PATH),
        ("sandbox/docker-compose.yml", APP.replace("build: .", "build: ../.devcontainer"), ""),
    ],
)
def test_a_development_compose_file_is_weak(tmp_path: Path, rel: str, text: str, why: str) -> None:
    out = _scan(tmp_path, {rel: text})
    assert out.findings, "the issues stay, only their confidence changes"
    for f in out.findings:
        assert f.evidence["dev_setup"] == (why or dev_files.BUILDS_DEV)
        got = assess(f.check_id, f.severity, f.evidence)
        assert got.level == WEAK
        assert got.reason == f"{rel} is for local development or tests only."


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        ("docker-compose.yml", CACHE),  # at the repo root: it may be the real one
        ("docker-compose.yml", APP),
        ("apps/api/docker-compose.yaml", APP),  # builds the app
        ("apps/api/docker-compose.yaml", CACHE.replace("redis:latest", "ghcr.io/me/shop")),
        ("deploy/docker-compose.yml", CACHE),  # a folder production runs from
        ("docker/docker-compose.yml", DB),
        ("docker-compose.prod.yml", APP + MAIL.split("\n", 1)[1]),  # named for production
        ("production/docker-compose.yml", SAYS),
        ("dev-ops/docker-compose.yml", APP),
        ("docker-compose.yml", "# For local development, use compose.dev.yaml instead\n" + APP),
        ("docker-compose.yml", "# Development and production use this file\n" + APP),
    ],
)
def test_the_file_that_may_ship_stays_strong(tmp_path: Path, rel: str, text: str) -> None:
    """The dangerous twins."""
    out = _scan(tmp_path, {rel: text})
    assert out.findings
    assert all("dev_setup" not in f.evidence for f in out.findings)
    assert set(_levels(out.findings).values()) == {STRONG}
    assert (
        "not a development or example file"
        in assess(out.findings[0].check_id, "medium", out.findings[0].evidence).reason
    )


def test_dockerfiles_follow_the_compose_file_that_builds_them(tmp_path: Path) -> None:
    prod = "services:\n  web:\n    build:\n      context: .\n      dockerfile: Dockerfile\n"
    files = {
        "docker-compose.yml": SAYS,  # says development only, builds box/Dockerfile
        "box/Dockerfile": DOCKERFILE,
        "dev/docker/db-testing/Containerfile": DOCKERFILE,
        "deploy/docker-compose.yml": prod.replace("context: .", "context: .."),
        "Dockerfile": DOCKERFILE,
        "worker/Dockerfile": DOCKERFILE,  # nothing builds it: we can't tell
    }
    out = _scan(tmp_path, files)
    marks = {f.evidence["file"]: f.evidence.get("dev_setup") for f in out.findings}
    assert marks == {
        "docker-compose.yml": dev_files.SAYS_SO,
        "box/Dockerfile": dev_files.BUILT_BY_DEV,
        "dev/docker/db-testing/Containerfile": dev_files.PATH,
        "deploy/docker-compose.yml": None,
        "Dockerfile": None,
        "worker/Dockerfile": None,
    }
    levels = _levels(out.findings)
    assert levels["box/Dockerfile", "code.container.root"] == WEAK
    assert levels["dev/docker/db-testing/Containerfile", "code.container.no_healthcheck"] == WEAK
    # The twins: the app's own image, and one only the production file builds.
    assert levels["Dockerfile", "code.container.root"] == STRONG
    assert levels["worker/Dockerfile", "code.container.root"] == STRONG


def test_a_dockerfile_two_compose_files_build_is_development_only_when_both_are(
    tmp_path: Path,
) -> None:
    build = "services:\n  web:\n    build: ./app\n"
    files = {"docker-compose.yml": build, "compose.dev.yaml": build, "app/Dockerfile": DOCKERFILE}
    assert dev_files.find(files) == {"compose.dev.yaml": dev_files.PATH}
    del files["docker-compose.yml"]
    assert dev_files.find(files)["app/Dockerfile"] == dev_files.BUILT_BY_DEV


def test_the_base_image_of_a_development_dockerfile_is_weak_and_read_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []

    def read(image: str, _: Path) -> dict[str, Any]:
        asked.append(image)
        pkg = {"name": "zlib1g", "version": "1", "fixed_version": "2", "advisories": 1}
        return {
            "image": image,
            "state": "scanned",
            "os": "debian 12",
            "packages": 1,
            "advisories": 1,
            "counts": {"high": 1},
            "exploited": 0,
            "severity": "high",
            "top": [{**pkg, "severity": "high"}],
        }

    monkeypatch.setattr(images, "scan_image", read)
    monkeypatch.setattr(images, "compare", lambda *_: ([], 0))
    files = {
        "dev/docker/Dockerfile": DOCKERFILE,
        "server/Dockerfile": DOCKERFILE.replace("php:8.3-apache", "debian:12.5"),
    }
    out = _scan(tmp_path, files)
    assert asked == ["debian:12.5", "php:8.3-apache"]  # the one that ships first
    holes = {f.evidence["file"]: f for f in out.findings if f.check_id == "code.image.holes"}
    dev = assess("code.image.holes", "medium", holes["dev/docker/Dockerfile"].evidence)
    assert dev.level == WEAK and "local development" in dev.reason
    ships = assess("code.image.holes", "medium", holes["server/Dockerfile"].evidence)
    assert ships.level == STRONG and "known holes" in ships.reason


def test_trivys_findings_for_a_development_dockerfile_are_marked_too(tmp_path: Path) -> None:
    def trivy(file: str) -> FindingIn:
        return FindingIn(
            check_id="code.config.DS-0026",
            category=Category.code,
            severity=Severity.info,
            title="No HEALTHCHECK",
            location=f"{REPO}/{file}",
            evidence={"file": file, "rule": "DS-0026", "line": 1},
        )

    found = [trivy("dev/docker/Dockerfile"), trivy("Dockerfile")]
    _scan(tmp_path, {"dev/docker/Dockerfile": DOCKERFILE, "Dockerfile": DOCKERFILE}, found)
    marks = {f.evidence["file"]: f.evidence.get("dev_setup") for f in found}
    assert marks == {"dev/docker/Dockerfile": dev_files.PATH, "Dockerfile": None}
    assert assess(found[0].check_id, "info", found[0].evidence).level == WEAK
    assert assess(found[1].check_id, "info", found[1].evidence).level == STRONG


@pytest.mark.parametrize(
    ("line", "says"),
    [
        ("# intended for development purposes only", True),
        ("# For local development.", True),
        ("# Development only: do not deploy", True),
        ("# NOT for production use", True),
        ("# Do not use this in production", True),
        ("# Only for testing", True),
        ("# Production image", False),
        ("# Used in development and production", False),
        ("# For local development see compose.dev.yaml", False),
        ("FROM node:22  # for local development", False),  # not a comment line
    ],
)
def test_what_counts_as_the_file_saying_so(line: str, says: bool) -> None:
    assert dev_files.says_so(f"{line}\nFROM node:22\n") is says
    assert dev_files.says_so("\n" * dev_files.HEAD_LINES + line) is False  # only the first lines
