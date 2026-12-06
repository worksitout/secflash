"""Development files in the code scan's scope: a dev container, an end-to-end test stack and a
dev compose file are left out like an excluded folder, a helper-script folder is rated one step
lower, and what must still be reported there is: a leaked key of a known kind, malware, an
exploited hole. Sample shapes written here, modelled on a benchmark of five public repos.

Uses: core.repo_scope, worker.jobs.code_scope, worker.jobs.cloud_setup. Used by: `pytest`.
"""

from pathlib import Path

import pytest

from core.findings import Category, FindingIn, Severity
from core.repo_scope import dev_excludes, helper_folder, path_in_scope
from worker.jobs import cloud_setup, code_scope
from worker.jobs.cloud_setup import images

DEV = dev_excludes([])


def _finding(check_id: str, severity: Severity = Severity.medium, **evidence: object) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=severity,
        title="x",
        location=f"me/shop/{evidence.get('file') or evidence.get('lockfile')}",
        summary="What it is.",
        evidence=dict(evidence),
    )


@pytest.mark.parametrize(
    "path",
    [
        ".devcontainer/docker-compose.yml",
        "playwright/docker-compose.yml",
        "playwright/compose/keycloak/Dockerfile",
        "playwright/package-lock.json",
        "web/e2e/login.ts",
        "cypress/support/commands.js",
        "docker/docker-compose-dev.yml",
        "docker-compose.dev.yml",
        "compose.local.yaml",
        "api/Dockerfile.dev",
    ],
)
def test_development_files_are_left_out(path: str) -> None:
    assert not path_in_scope(path, [], DEV)


@pytest.mark.parametrize(
    "path",
    [
        "docker-compose.yml",
        "docker/docker-compose.yml",
        "compose.yaml",
        "docker-compose.prod.yml",
        "Dockerfile",
        "docker/Dockerfile.alpine",
        "src/devices/list.ts",
        "package-lock.json",
        "scripts/release.js",
    ],
)
def test_what_ships_stays_in_scope(path: str) -> None:
    assert path_in_scope(path, [], DEV)


def test_naming_a_dev_folder_in_the_include_list_brings_it_back() -> None:
    assert "playwright" not in dev_excludes(["playwright", "src"])
    assert ".devcontainer" in dev_excludes(["playwright", "src"])
    assert "playwright" in dev_excludes(["src"])


def test_a_finding_about_a_development_file_is_not_reported() -> None:
    exclude = ["tests"]
    for check_id, evidence in [
        ("code.compose.db_port", {"file": "playwright/docker-compose.yml"}),
        ("code.compose.docker_socket", {"file": ".devcontainer/docker-compose.yml"}),
        ("code.config.DS-0002", {"file": "playwright/compose/keycloak/Dockerfile"}),
        ("code.image.holes", {"file": "playwright/compose/keycloak/Dockerfile"}),
        ("code.secret.generic-api-key", {"file": "e2e/setup.ts"}),
    ]:
        assert not code_scope.reported(check_id, evidence, [], exclude, DEV), check_id
        # The same finding in a file that ships is reported.
        moved = {k: str(v).split("/")[-1] if k != "package" else v for k, v in evidence.items()}
        assert code_scope.reported(check_id, moved, [], exclude, DEV), check_id


def test_a_real_key_malware_and_an_exploited_hole_count_in_a_development_file() -> None:
    """The dangerous twins: none of these is about what ships, all of them are a problem."""
    for check_id, evidence in [
        ("code.secret.openai-api-key", {"file": "playwright/global-setup.ts"}),
        ("code.secret.aws-access-token", {"file": ".devcontainer/devcontainer.env"}),
        ("code.secret.stripe-access-token", {"file": "docker/docker-compose-dev.yml"}),
        ("code.malicious", {"lockfile": "playwright/package-lock.json", "package": "evil"}),
        ("code.exploited", {"lockfile": "e2e/package-lock.json", "package": "old"}),
    ]:
        assert code_scope.reported(check_id, evidence, [], [], DEV), check_id
    # The owner's own exclude list still applies to them, as before.
    in_tests = {"file": "tests/fixtures/keys.py"}
    assert not code_scope.reported("code.secret.openai-api-key", in_tests, [], ["tests"], DEV)
    # A key found in a dev file and in one that ships is reported for the one that ships.
    places = {"places": [{"file": "e2e/a.ts"}, {"file": "src/a.ts"}], "file": "e2e/a.ts"}
    assert code_scope.reported("code.secret.generic-api-key", places, [], [], DEV)


def test_helper_script_folders_are_only_the_ones_at_the_root() -> None:
    assert helper_folder("scripts/bump-version.js") == "scripts"
    assert helper_folder("extra/release/final.mjs") == "extra"
    assert helper_folder("public/scripts/app.js") == ""
    assert helper_folder("src/tools/format.ts") == ""
    assert helper_folder("scripts") == ""


def test_a_finding_in_a_helper_folder_is_one_step_lower_and_says_so() -> None:
    shell = _finding("code.pattern.shell", file="extra/release/lib.mjs")
    served = _finding("code.pattern.shell", file="public/scripts/app.js")
    hole = _finding("code.dependency", Severity.critical, lockfile="tools/package-lock.json")
    info = _finding("code.container.no_healthcheck", Severity.info, file="extra/push/Dockerfile")
    low, same, lower_hole, still_info = code_scope.by_place([shell, served, hole, info], DEV)
    assert low.severity == Severity.info and low.evidence["helper_folder"] == "extra"
    assert "extra/, a folder of helper scripts" in (low.summary or "")
    assert "couldn't tell" in (low.summary or "")
    assert low.check_id == shell.check_id and low.location == shell.location  # the same row
    assert same is served
    assert lower_hole.severity == Severity.medium
    assert still_info is info


def test_keys_malware_and_exploited_holes_keep_their_rating_in_a_helper_folder() -> None:
    rows = [
        _finding("code.secret.github-pat", Severity.critical, file="scripts/deploy.sh"),
        _finding("code.secret.generic-api-key", Severity.medium, file="scripts/deploy.sh"),
        _finding("code.malicious", Severity.critical, lockfile="scripts/package-lock.json"),
        _finding("code.exploited", Severity.critical, lockfile="tools/package-lock.json"),
    ]
    assert code_scope.by_place(rows, DEV) == rows


def test_a_package_hole_in_a_development_lockfile_is_info_and_says_so() -> None:
    test_stack = _finding(
        "code.dependency", lockfile="playwright/package-lock.json", package="mysql2"
    )
    assert code_scope.reported(test_stack.check_id, test_stack.evidence, [], [], DEV)
    (low,) = code_scope.by_place([test_stack], DEV)
    assert low.severity == Severity.info and low.evidence["dev_file"] is True
    assert "Development file: playwright/package-lock.json" in (low.summary or "")
    assert low.check_id == test_stack.check_id and low.location == test_stack.location
    # The dangerous twin: a hole in the app's own lockfile keeps its rating.
    own = _finding("code.dependency", Severity.critical, lockfile="package-lock.json", package="x")
    assert code_scope.by_place([own], DEV) == [own]
    # The owner's own exclude list still drops a lockfile, as before.
    in_tests = {"lockfile": "tests/package-lock.json", "package": "x"}
    assert not code_scope.reported("code.dependency", in_tests, [], ["tests"], DEV)


COMPOSE = "services:\n  db:\n    image: postgres:17.2\n    ports:\n      - '5432:5432'\n"


def test_the_setup_file_reader_skips_dev_compose_and_test_dockerfiles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str] = []

    def no_image(image: str, _: Path) -> dict[str, str]:
        asked.append(image)
        return {"image": image, "state": "failed", "reason": "off"}

    monkeypatch.setattr(images, "scan_image", no_image)
    for rel in ("docker-compose.yml", "docker/docker-compose-dev.yml", "playwright/compose.yml"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(COMPOSE, encoding="utf-8")
    (tmp_path / "playwright" / "Dockerfile").write_text("FROM debian:trixie-slim\n", "utf-8")
    out = cloud_setup.scan(tmp_path, "me/shop", "a" * 40, [], DEV, [], tmp_path)
    files = {f.evidence["file"] for f in out.findings}
    # The production compose file still publishes its database port: reported.
    assert files == {"docker-compose.yml"}
    assert "code.compose.db_port" in {f.check_id for f in out.findings}
    # The test Dockerfile's base image is never read; the production compose file's image is.
    assert asked == ["postgres:17.2"]
