"""Which stage of a Dockerfile the container checks are about: the one that runs the app, not a
stage that is only built from, a file that only builds a package, a base image or a template.
Also: Trivy's Dockerfile findings judged against our reading, no Dockerfile lint rule above info,
and a stand-in address in a build stage is not a key. Each loosened rule has its twin that must
still be reported. Sample shapes written here, modelled on a benchmark of five public repos.

Uses: worker.jobs.cloud_setup, worker.jobs.code_config, worker.jobs.code_agents.checks.
Used by: `pytest`.
"""

from pathlib import Path

import pytest

from core.findings import Category, FindingIn, Severity
from worker.jobs import cloud_setup, code_config
from worker.jobs.cloud_setup import dockerfile, images
from worker.jobs.code_agents.checks import named_secret

REPO, SHA = "me/shop", "a" * 40

# The app's image: runs as root, no health check.
APP = """FROM golang:1.24 AS build
RUN apt-get update && apt-get install -y build-essential
RUN make app

FROM debian:bookworm-slim
COPY --from=build /src/app /usr/bin/app
CMD ["/usr/bin/app"]
"""
# A container that only builds a .deb: its program is a build script.
DEB = """FROM golang:1.24 AS build
RUN apt-get update -q && apt-get install -y -qq build-essential devscripts debhelper
ADD . /src
CMD ["/src/packaging/debian/build.sh"]
"""
# One that only builds an .rpm: no program, packaging tools installed.
RPM = """FROM golang:1.24 AS build
RUN make app

FROM rockylinux:9
RUN dnf install -y rpm-build systemd-rpm-macros
COPY --from=build /src/app /root/rpmbuild/SOURCES/app
"""
NONROOT = """FROM golang:1.24 AS build
RUN make app

FROM gcr.io/distroless/base-debian12:nonroot
COPY --from=build /src/app /usr/bin/app
CMD ["/usr/bin/app"]
"""
# Several targets; the last stage is a CI helper, the one that ships is named release.
TARGETS = """ARG BASE_IMAGE=example/app-base:3
FROM example/app-base:3 AS build
USER node
RUN npm ci

FROM $BASE_IMAGE AS release
COPY --from=build /app /app
HEALTHCHECK CMD node healthcheck.js
CMD ["node", "server.js"]

FROM release AS rootless
USER node

FROM example/app-base:3 AS upload-artifact
ARG VERSION
RUN tar -zcf /tmp/app.tar.gz /app
"""
# Two stages start a program and neither name says which one ships.
UNCLEAR = """FROM node:22.11.0 AS worker
CMD ["node", "worker.js"]

FROM node:22.11.0 AS tools
RUN npm ci
"""
ALIASES = """FROM rust:1.82-alpine AS build_amd64
FROM rust:1.82-alpine AS build_arm64
FROM --platform=$BUILDPLATFORM build_${TARGETARCH}${TARGETVARIANT} AS build
RUN cargo build --release

FROM alpine:3.20
USER app
HEALTHCHECK CMD /healthcheck.sh
CMD ["/start.sh"]
"""


@pytest.fixture(autouse=True)
def asked(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """No image is ever pulled; the list says which ones the scan wanted to read."""
    seen: list[str] = []

    def no_image(image: str, _: Path) -> dict[str, str]:
        seen.append(image)
        return {"image": image, "state": "failed", "reason": "off"}

    monkeypatch.setattr(images, "scan_image", no_image)
    return seen


def _kinds(text: str, rel: str = "Dockerfile") -> set[str]:
    found = dockerfile.checks(text, dockerfile.parse(text), rel)
    return {k for k, places in found.items() if places}


def _trivy(file: str, rule: str, rating: str, line: int | None = None) -> FindingIn:
    return FindingIn(
        check_id=f"code.config.{rule}",
        category=Category.code,
        severity=code_config.severity(rule, rating),
        title=f"{file}: {rule}",
        location=f"{REPO}/{file}",
        summary="Trivy's words.",
        evidence={"file": file, "rule": rule, "line": line},
    )


def _scan(root: Path, files: dict[str, str], found: list[FindingIn]) -> cloud_setup.SetupScan:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return cloud_setup.scan(root, REPO, SHA, [], [], found, root)


def test_a_production_dockerfile_running_as_root_is_still_reported() -> None:
    """The dangerous twin of everything below."""
    assert _kinds(APP) == {dockerfile.ROOT, dockerfile.NO_HEALTHCHECK}
    assert _kinds(APP, "packaging/docker/Dockerfile") == {
        dockerfile.ROOT,
        dockerfile.NO_HEALTHCHECK,
    }
    assert _kinds(APP.replace("CMD", "USER 0\nCMD")) >= {dockerfile.ROOT}


def test_a_file_that_only_builds_a_package_has_no_root_or_health_check_finding() -> None:
    for text, rel in [(DEB, "packaging/debian/Dockerfile"), (RPM, "packaging/rpm/Dockerfile")]:
        doc = dockerfile.parse(text)
        assert dockerfile.purpose(rel, doc) == dockerfile.BUILD
        assert _kinds(text, rel) == set()
        assert dockerfile.shipped_base(doc, rel) is None  # its base image is not read
    # A compiler image, by its file name, with no program of its own.
    compiler = "FROM golang:1.24\nRUN go build ./extra/healthcheck.go\n"
    assert _kinds(compiler, "docker/builder-go.dockerfile") == set()
    # The same lines in a file that isn't named a builder: an app image, reported.
    assert _kinds(compiler, "docker/Dockerfile") == {dockerfile.ROOT, dockerfile.NO_HEALTHCHECK}
    # A program named "build" is a build; a script that starts a server isn't, nor `make run`.
    for program, want in [
        ("CMD ./build-all.sh", "build"),
        ('CMD ["sh", "scripts/start-docker.sh"]', ""),
        ("CMD make run", ""),
    ]:
        assert dockerfile.purpose("Dockerfile", dockerfile.parse(f"FROM a:1\n{program}\n")) == want


def test_a_base_image_file_keeps_root_and_drops_the_health_check() -> None:
    base = "FROM node:22.11.0-slim AS base-slim\nRUN apt-get update\n"
    assert _kinds(base, "docker/debian-base.dockerfile") == {dockerfile.ROOT}


def test_a_nonroot_tag_is_not_root_and_an_explicit_root_user_still_is() -> None:
    assert _kinds(NONROOT) == {dockerfile.NO_HEALTHCHECK}
    assert dockerfile.ROOT in _kinds(NONROOT.replace("CMD", "USER root\nCMD"))
    assert dockerfile.ROOT in _kinds(NONROOT.replace(":nonroot", ":latest"))


def test_the_stage_named_release_ships_when_the_last_stage_is_a_helper() -> None:
    doc = dockerfile.parse(TARGETS)
    at, sure = dockerfile.target(doc)
    assert doc.stages[at].name == "release" and sure
    # release has a HEALTHCHECK and no USER: root is real, "no health check" was wrong.
    assert _kinds(TARGETS) == {dockerfile.ROOT}
    stage, where = dockerfile.shipped_base(doc) or (None, "")
    assert stage is not None and stage.image == "example/app-base:3" and where == "stage release"


def test_when_we_cant_tell_which_stage_ships_it_is_info_and_says_so(tmp_path: Path) -> None:
    doc = dockerfile.parse(UNCLEAR)
    assert dockerfile.target(doc) == (1, False)
    out = _scan(tmp_path, {"Dockerfile": UNCLEAR}, [])
    by = {f.check_id: f for f in out.findings}
    root = by["code.container.root"]
    assert root.severity == Severity.info and "couldn't tell which stage" in (root.summary or "")
    # Trivy's own root finding for the same file is kept, lowered and says the same.
    trivy = [_trivy("Dockerfile", "DS-0002", "HIGH")]
    out = _scan(tmp_path, {"Dockerfile": UNCLEAR}, trivy)
    assert trivy[0].severity == Severity.info and "couldn't tell" in (trivy[0].summary or "")
    assert "code.container.root" not in {f.check_id for f in out.findings}  # one row


def test_from_an_earlier_stage_through_a_build_argument_is_not_an_untagged_image(
    tmp_path: Path,
) -> None:
    doc = dockerfile.parse(ALIASES)
    assert doc.stages[2].parent == 0 and doc.stages[2].image == ""
    assert _kinds(ALIASES) == set()
    # Trivy reads "build_" as an image with no tag: taken out. A real untagged image stays.
    found = [
        _trivy("Dockerfile", "DS-0001", "MEDIUM", 3),
        _trivy("b/Dockerfile", "DS-0001", "MEDIUM", 1),
    ]
    _scan(tmp_path, {"Dockerfile": ALIASES, "b/Dockerfile": "FROM node\nUSER node\n"}, found)
    assert [f.evidence["file"] for f in found] == ["b/Dockerfile"]


def test_a_template_is_not_a_dockerfile() -> None:
    assert not dockerfile.is_dockerfile("docker/Dockerfile.j2")
    assert not dockerfile.is_dockerfile("Dockerfile.tmpl")
    assert dockerfile.is_dockerfile("docker/Dockerfile.alpine")


def test_trivy_findings_about_a_stage_that_doesnt_ship_are_taken_out(
    tmp_path: Path, asked: list[str]
) -> None:
    files = {
        "Dockerfile": APP,
        "packaging/rpm/Dockerfile": RPM,
        "packaging/debian/Dockerfile": DEB,
        "distroless/Dockerfile": NONROOT,
    }
    found = [
        _trivy("Dockerfile", "DS-0029", "HIGH", 2),  # install flags in the build stage
        _trivy("Dockerfile", "DS-0002", "HIGH"),  # the app's image runs as root: real
        _trivy("Dockerfile", "DS-0026", "LOW"),
        _trivy("packaging/rpm/Dockerfile", "DS-0002", "HIGH"),
        _trivy("packaging/rpm/Dockerfile", "DS-0019", "HIGH", 5),
        _trivy("packaging/rpm/Dockerfile", "DS-0026", "LOW"),
        _trivy("packaging/debian/Dockerfile", "DS-0029", "HIGH", 2),
        _trivy("packaging/debian/Dockerfile", "DS-0005", "LOW", 3),  # ADD for COPY: style, true
        _trivy("distroless/Dockerfile", "DS-0002", "HIGH"),
        _trivy("distroless/Dockerfile", "DS-0026", "LOW"),
        _trivy("k8s/deploy.yaml", "KSV-0017", "CRITICAL"),  # not a Dockerfile rule: untouched
    ]
    out = _scan(tmp_path, files, found)
    left = {(f.evidence["file"], f.evidence["rule"], f.severity.value) for f in found}
    assert left == {
        ("Dockerfile", "DS-0002", "medium"),
        ("Dockerfile", "DS-0026", "info"),
        ("packaging/debian/Dockerfile", "DS-0005", "info"),
        ("distroless/Dockerfile", "DS-0026", "info"),
        ("k8s/deploy.yaml", "KSV-0017", "critical"),
    }
    assert out.findings == []  # ours never double Trivy's, and add nothing for the builders
    # Only the images that ship are read for known holes: not rockylinux, not the .deb builder.
    assert sorted(asked) == ["debian:bookworm-slim", "gcr.io/distroless/base-debian12:nonroot"]


def test_the_same_install_line_in_the_stage_that_ships_is_still_reported(tmp_path: Path) -> None:
    text = "FROM debian:bookworm-slim\nRUN apt-get update && apt-get install -y curl\nUSER app\n"
    found = [_trivy("Dockerfile", "DS-0029", "HIGH", 2)]
    _scan(tmp_path, {"Dockerfile": text}, found)
    assert [f.severity for f in found] == [Severity.info]


@pytest.mark.parametrize(
    ("rule", "rating", "want"),
    [
        ("DS-0011", "CRITICAL", Severity.info),  # COPY target without a slash: style
        ("DS-0007", "CRITICAL", Severity.info),  # several ENTRYPOINT lines
        ("DS-0029", "HIGH", Severity.info),  # image size
        ("DS-0019", "HIGH", Severity.info),
        ("DS-0005", "LOW", Severity.info),
        ("DS-0026", "LOW", Severity.info),
        ("DS-0001", "MEDIUM", Severity.medium),
        ("DS-0002", "HIGH", Severity.medium),
        ("DS-0031", "CRITICAL", Severity.medium),  # a Dockerfile rule is medium at most
        ("KSV-0017", "CRITICAL", Severity.critical),  # other files keep Trivy's rating
        ("AVD-AWS-0107", "CRITICAL", Severity.critical),
    ],
)
def test_no_dockerfile_rule_is_critical(rule: str, rating: str, want: Severity) -> None:
    assert code_config.severity(rule, rating) == want
    report = {
        "Results": [
            {
                "Target": "Dockerfile",
                "Misconfigurations": [
                    {"ID": rule, "Status": "FAIL", "Severity": rating, "Title": "t"}
                ],
            }
        ]
    }
    (f,) = code_config.trivy_findings(report, REPO)
    assert f.severity == want and f.check_id == f"code.config.{rule}"


def test_a_stand_in_address_is_not_a_key_and_a_real_password_is(tmp_path: Path) -> None:
    assert not named_secret("DATABASE_URL", "postgresql://user:pass@localhost:5432/dummy")
    assert not named_secret("DATABASE_URL", "postgres://app:password@db:5432/app")
    assert not named_secret("DATABASE_URL", "postgres://app:" + "Kx7mQ2vLp9" + "@localhost/dummy")
    real = "postgres://app:" + "Kx7mQ2vLp9" + "@db.internal:5432/shop"
    assert named_secret("DATABASE_URL", real)
    build_stage = (
        f'FROM node:22.11.0 AS builder\nENV DATABASE_URL="{real}"\nFROM node:22.11.0\nUSER node\n'
    )
    out = _scan(tmp_path, {"Dockerfile": build_stage}, [])
    assert "code.container.secret" in {f.check_id for f in out.findings}  # also in a build stage
    dummy = build_stage.replace(real, "postgresql://user:pass@localhost:5432/dummy")
    out = _scan(tmp_path, {"Dockerfile": dummy}, [])
    assert "code.container.secret" not in {f.check_id for f in out.findings}
