"""Tests for the container checks in the code scan: reading a Dockerfile's stages (ARG defaults,
multi-stage, which image ships), its five checks, the compose file's five checks, that Trivy's
own Dockerfile findings are reworded and never doubled, that no key value is stored, and that a
file it couldn't read closes nothing. Sample repos are written into a temp folder; keys are put
together at run time so no key-shaped text sits in this repo.

Uses: worker.jobs.cloud_setup, core.codes, core.findings. Used by: pytest.
"""

from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Category, FindingIn, Severity
from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import compose, dockerfile, images

REPO, SHA = "me/shop", "abc123def4567890"
OWN_KEY = "q7Zp2LmX9aVtR4cYw8Ns" + "3fGh6JkD"

RISKY = f"""# syntax=docker/dockerfile:1
ARG NODE=22
FROM node:${{NODE}} AS build
WORKDIR /app
ARG NPM_TOKEN={OWN_KEY}
RUN npm ci \\
    # a comment inside a continued line
    && npm run build

FROM node
ENV API_SECRET={OWN_KEY} PORT=3000
ADD https://example.com/tool.tar.gz /tmp/
COPY --from=build /app/dist ./dist
CMD ["node", "dist/server.js"]
"""

CLEAN = """FROM python:3.12.7-slim-bookworm AS base
RUN useradd --system app
FROM base
ADD --checksum=sha256:0000 https://example.com/x.tgz /tmp/
USER app
HEALTHCHECK CMD curl -f http://127.0.0.1:8000/health
CMD ["python", "-m", "app"]
"""


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _scan(root: Path, found: list[FindingIn] | None = None) -> cloud_setup.SetupScan:
    return cloud_setup.scan(root, REPO, SHA, [], [], found if found is not None else [], root)


@pytest.fixture(autouse=True)
def no_trivy(monkeypatch: pytest.MonkeyPatch) -> None:
    """These tests are about files: no image is ever asked for."""
    monkeypatch.setattr(
        images, "scan_image", lambda image, _: {"image": image, "state": "failed", "reason": "off"}
    )


@pytest.mark.parametrize(
    ("rel", "yes"),
    [
        ("Dockerfile", True),
        ("api/Dockerfile.prod", True),
        ("infra/docker/worker.Dockerfile", True),
        ("Containerfile", True),
        ("docs/dockerfile.md", False),
        ("Dockerfile.md.bak/readme", False),
    ],
)
def test_which_files_are_dockerfiles(rel: str, yes: bool) -> None:
    assert dockerfile.is_dockerfile(rel) is yes


def test_stages_fill_in_arg_defaults_and_follow_the_stage_that_ships() -> None:
    doc = dockerfile.parse(RISKY)
    build, final = doc.stages
    assert (build.image, build.name, build.line) == ("node:22", "build", 3)
    assert (final.image, final.parent) == ("node", None)
    stage, where = dockerfile.shipped_base(doc) or (None, "")
    assert stage is final and where == "final stage"
    # A final stage that starts from an earlier one ships that one's image.
    stage, where = dockerfile.shipped_base(dockerfile.parse(CLEAN)) or (None, "")
    assert stage is not None and stage.image == "python:3.12.7-slim-bookworm"
    assert where == "final stage, built on stage base"


def test_an_arg_with_no_default_is_not_guessed() -> None:
    doc = dockerfile.parse("ARG BASE\nFROM ${BASE}\nUSER app\n")
    assert doc.stages[0].image == "" and doc.stages[0].raw == "${BASE}"
    assert dockerfile.checks("", doc)[dockerfile.UNPINNED] == []
    filled = dockerfile.parse("ARG TAG\nFROM node:${TAG:-20.1}\n")
    assert filled.stages[0].image == "node:20.1"
    assert dockerfile.shipped_base(dockerfile.parse("FROM scratch\nCOPY app /app\n")) is None


def test_a_risky_dockerfile(tmp_path: Path) -> None:
    _write(tmp_path, "Dockerfile", RISKY)
    out = {f.check_id: f for f in _scan(tmp_path).findings}
    assert set(out) == {
        "code.container.base_unpinned",
        "code.container.root",
        "code.container.secret",
        "code.container.add_url",
        "code.container.no_healthcheck",
    }
    unpinned = out["code.container.base_unpinned"]
    # node:22 names a version; the bare "node" of the stage that ships doesn't.
    assert unpinned.evidence["found"] == ["node"] and unpinned.evidence["lines"] == [10]
    assert unpinned.severity == Severity.medium and unpinned.category == Category.code
    assert unpinned.location == "me/shop/Dockerfile#base_unpinned"
    assert unpinned.evidence["link"].endswith("/blob/abc123def4567890/Dockerfile#L10")
    assert resolve(unpinned.check_id, "code").code == "SF-CLD-901"
    secret = out["code.container.secret"]
    # gitleaks' own rule, where one matched the line, is named after the setting.
    assert [w.split(" ")[0] for w in secret.evidence["found"]] == ["NPM_TOKEN", "API_SECRET"]
    assert secret.evidence["lines"] == [5, 11]
    assert out["code.container.add_url"].evidence["found"] == ["example.com"]
    assert out["code.container.no_healthcheck"].severity == Severity.info
    assert "no USER line" in out["code.container.root"].summary
    assert OWN_KEY not in "".join(f.model_dump_json() for f in out.values())


def test_a_clean_dockerfile_finds_nothing(tmp_path: Path) -> None:
    _write(tmp_path, "Dockerfile", CLEAN)
    scan = _scan(tmp_path)
    assert scan.findings == [] and scan.unread == set()
    assert scan.data["dockerfiles"] == [{"file": "Dockerfile", "stages": 2, "found": 0}]


def test_user_root_set_last_still_counts(tmp_path: Path) -> None:
    _write(tmp_path, "Dockerfile", "FROM node:22.1\nUSER node\nUSER 0:0\nHEALTHCHECK NONE\n")
    out = {f.check_id: f for f in _scan(tmp_path).findings}
    assert set(out) == {"code.container.root", "code.container.no_healthcheck"}
    assert "USER root" in out["code.container.root"].summary


def _trivy(rule: str, file: str = "Dockerfile") -> FindingIn:
    return FindingIn(
        check_id=f"code.config.{rule}",
        category=Category.code,
        severity=Severity.medium,
        title=f"{file}: Image user should not be 'root'",
        location=f"{REPO}/{file}",
        summary="Running containers with 'root' user can lead to a container escape situation.",
        evidence={"file": file, "rule": rule},
        fix="Add 'USER <non root user name>' line to the Dockerfile",
    )


def test_trivys_rule_keeps_its_row_and_takes_our_words(tmp_path: Path) -> None:
    _write(tmp_path, "Dockerfile", RISKY)
    _write(tmp_path, "api/Dockerfile", RISKY)
    theirs = [_trivy("DS-0002"), _trivy("DS002", "api/Dockerfile"), _trivy("DS-0013")]
    ours = _scan(tmp_path, theirs).findings
    # Trivy said "root" for both files (the old and the new spelling of its rule): no row of ours.
    assert not [f for f in ours if f.check_id == "code.container.root"]
    assert len([f for f in ours if f.check_id == "code.container.no_healthcheck"]) == 2
    assert (
        theirs[0].check_id == "code.config.DS-0002" and theirs[0].location == "me/shop/Dockerfile"
    )
    assert theirs[0].title == "Container runs as root: Dockerfile"
    assert theirs[0].summary.startswith("The Dockerfile never switches away from root")
    assert "USER" in theirs[0].fix
    assert resolve(theirs[0].check_id, "code").code == "SF-SEC-703"  # its code stays
    # A rule of Trivy's we have no words for is left as Trivy wrote it.
    assert theirs[2].title == "Dockerfile: Image user should not be 'root'"


COMPOSE = """services:
  db:
    image: postgres
    ports:
      - "5432:5432"
  cache:
    image: redis:7.4
    mem_limit: 256m
    ports:
      - "127.0.0.1:6379:6379"
      - target: 6379
        published: 6380
  proxy:
    image: traefik:${TRAEFIK_TAG}
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    deploy:
      resources:
        limits:
          memory: 128M
  api:
    build: .
    image: shop-api
    ports:
      - "${BIND:-127.0.0.1}:5432:5432"
      - "8000:8000"
"""


def test_a_risky_compose_file(tmp_path: Path) -> None:
    _write(tmp_path, "docker-compose.yml", COMPOSE)
    out = {f.check_id: f for f in _scan(tmp_path).findings}
    assert set(out) == {
        "code.compose.privileged",
        "code.compose.docker_socket",
        "code.compose.db_port",
        "code.compose.no_memory_limit",
        "code.compose.image_unpinned",
    }
    ports = out["code.compose.db_port"]
    # 127.0.0.1 is the machine itself, a variable can't be read, 8000 is no database.
    assert ports.evidence["found"] == [
        "service db: PostgreSQL on port 5432",
        "service cache: Redis on port 6379",
    ]
    assert ports.evidence["lines"] == [5, 12] and ports.severity == Severity.medium
    assert out["code.compose.privileged"].evidence["lines"] == [15]
    assert out["code.compose.docker_socket"].evidence["found"] == ["service proxy"]
    # A built image's name is ours, and a tag from a variable can't be read.
    assert out["code.compose.image_unpinned"].evidence["found"] == ["service db: postgres"]
    memory = out["code.compose.no_memory_limit"]
    assert memory.evidence["found"] == ["service db", "service api"]
    assert memory.severity == Severity.info
    assert resolve("code.compose.docker_socket", "code").code == "SF-CLD-907"


@pytest.mark.parametrize(
    ("rel", "yes"),
    [
        ("docker-compose.yml", True),
        ("compose.yaml", True),
        ("deploy/docker-compose.prod.yml", True),
        ("compose-notes.txt", False),
        ("decompose.yml", False),
    ],
)
def test_which_files_are_compose_files(rel: str, yes: bool) -> None:
    assert compose.is_compose(rel) is yes


def test_an_unreadable_file_closes_nothing(tmp_path: Path) -> None:
    _write(tmp_path, "docker-compose.yml", "services: [not, a, mapping")
    _write(tmp_path, "Dockerfile", CLEAN)
    scan = _scan(tmp_path)
    assert scan.unread == {"docker-compose.yml"} and scan.findings == []
    assert "1 not readable" in scan.status
    held = {"file": "docker-compose.yml"}
    assert scan.keep_open("code.compose.privileged", held)
    assert not scan.keep_open("code.container.root", {"file": "Dockerfile"})
    assert not scan.keep_open("code.secret.github-pat", held)
    # A base image that wasn't read keeps its issue open; the file's own checks still close.
    assert scan.keep_open("code.image.holes", {"file": "Dockerfile"})


def test_scope_and_no_files(tmp_path: Path) -> None:
    _write(tmp_path, "tests/Dockerfile", RISKY)
    out = cloud_setup.scan(tmp_path, REPO, SHA, [], ["tests"], [], tmp_path)
    assert out.findings == [] and out.status == "no setup files"
    assert out.data["dockerfiles"] == [] and out.data["images"] == []
