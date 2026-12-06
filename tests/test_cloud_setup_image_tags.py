"""Tests for picking newer tags of a base image: how a tag is read as version and suffix, and
which tags are picked from a registry's list (the newest operating system release of the same
version, the highest version with the same suffix). Pure functions, no network.

Uses: worker.jobs.cloud_setup.image_tags. Used by: pytest.
"""

import pytest

from worker.jobs.cloud_setup import image_tags
from worker.jobs.cloud_setup.image_tags import Tag

NODE = [
    "latest", "lts", "lts-slim", "current", "slim", "alpine", "bookworm", "iron", "iron-slim",
    "18", "18-slim", "20", "20-slim", "20-alpine", "20-bookworm", "20-bookworm-slim",
    "20-bullseye", "20-trixie", "20-trixie-slim", "20-alpine3.19", "20-alpine3.20",
    "20-alpine3.22", "20.11", "20.11-slim", "20.11.1", "20.11.1-slim", "20.11.1-alpine3.19",
    "20.11.1-alpine3.18", "20.19.5-slim", "20.19.5-alpine3.19", "20.19.5-alpine3.22",
    "22", "22-slim", "22-alpine", "22-bookworm", "22.20.0-slim", "22.20.0-alpine3.22",
    "24", "24-slim", "24-alpine", "24-bookworm", "24-trixie", "24.9.0-slim", "24.9.0-alpine3.19",
    "25", "25-slim", "25-alpine", "25-bookworm", "25.0.0-slim", "25.0.0-alpine3.22",
    "26-rc-slim", "26.0.0-rc.1-slim", "26.0.0-nightly-slim", "26-beta-slim", "26-slim-dev",
    "v26-slim", "26_slim", "26-Slim",
]  # fmt: skip
PYTHON = [
    "3", "3-slim", "3.12", "3.12-slim", "3.12-slim-bookworm", "3.12-slim-trixie",
    "3.12-slim-bullseye", "3.12-bookworm", "3.12-alpine3.20", "3.12.7-slim-bookworm",
    "3.13-slim-bookworm", "3.13-slim-trixie", "3.14-slim-bookworm", "3.14-slim-trixie",
    "3.15.0a1-slim-bookworm", "3.15-rc-slim-bookworm", "3.14.0rc2-slim-bookworm",
]  # fmt: skip


@pytest.mark.parametrize(
    ("tag", "want"),
    [
        ("20-slim", Tag("", (20,), "slim")),
        ("20", Tag("", (20,), "")),
        ("1.25", Tag("", (1, 25), "")),
        ("20.11.1-alpine3.19", Tag("", (20, 11, 1), "alpine3.19")),
        ("3.12-slim-bookworm", Tag("", (3, 12), "slim-bookworm")),
        ("8.0-bookworm-slim", Tag("", (8, 0), "bookworm-slim")),
        ("v2.4.1", Tag("v", (2, 4, 1), "")),
        ("22.04", Tag("", (22, 4), "")),
        ("12.4-devel-ubuntu22.04", Tag("", (12, 4), "devel-ubuntu22.04")),
    ],
)
def test_a_tag_is_a_version_and_a_suffix(tag: str, want: Tag) -> None:
    assert image_tags.parse(tag) == want


@pytest.mark.parametrize(
    "tag",
    [
        "",
        "latest",
        "slim",
        "bookworm",
        "lts-slim",
        "iron",
        "nonroot",
        "stable-alpine",
        "20-rc-slim",
        "20.0.0-rc.1",
        "20.0.0-rc1-slim",
        "20-beta",
        "20-alpha.3-slim",
        "20-nightly",
        "20-nightly20240101-slim",
        "20-dev",
        "20-slim-dev",
        "20-preview",
        "3.15.0a1-slim",
        "3.14.0rc2",
        "20-",
        "20..1",
        "20.x",
        "1.2.3.4.5",
        "20_slim",
        "sha256:" + "a" * 64,
        "20-slim@sha256:" + "a" * 64,
        "20 slim",
        "123456789",
    ],  # fmt: skip
)
def test_other_tags_are_not_read_as_versions(tag: str) -> None:
    assert image_tags.parse(tag) is None
    assert image_tags.pick(tag, NODE + PYTHON) == []


@pytest.mark.parametrize(
    ("word", "want"),
    [
        ("bookworm", ("debian", (4,))),
        ("trixie", ("debian", (5,))),
        ("jammy", ("ubuntu", (4,))),
        ("alpine3.19", ("alpine", (3, 19))),
        ("alpine3.9", ("alpine", (3, 9))),
        ("alpine", None),
        ("slim", None),
        ("alpine3", None),
        ("bookworms", None),
    ],
)
def test_which_words_name_an_operating_system_release(
    word: str, want: tuple[str, tuple[int, ...]] | None
) -> None:
    assert image_tags.release(word) == want


@pytest.mark.parametrize(
    ("current", "tags", "even", "want"),
    [
        # A plain suffix follows the newest release by itself: only the newest version.
        ("20-slim", NODE, True, ["24-slim"]),
        ("20-slim", NODE, False, ["25-slim"]),
        ("20", NODE, True, ["24"]),
        ("20-alpine", NODE, True, ["24-alpine"]),
        # As many version parts as the current tag has.
        ("20.11.1-slim", NODE, True, ["24.9.0-slim"]),
        ("20.11-slim", NODE, True, []),
        # A named release: the same version on the newest one, then the newest version.
        ("20-bookworm", NODE, True, ["20-trixie", "24-bookworm"]),
        ("20-bullseye", NODE, True, ["20-trixie"]),
        ("20-bookworm-slim", NODE, True, ["20-trixie-slim"]),
        ("20-alpine3.19", NODE, True, ["20-alpine3.22"]),
        ("20.11.1-alpine3.19", NODE, True, ["24.9.0-alpine3.19"]),
        ("20.19.5-alpine3.19", NODE, True, ["20.19.5-alpine3.22", "24.9.0-alpine3.19"]),
        ("3.12-slim-bookworm", PYTHON, False, ["3.12-slim-trixie", "3.14-slim-bookworm"]),
        # Already the newest of both: nothing.
        ("25-slim", NODE, False, []),
        ("24-trixie", NODE, True, []),
        ("3.14-slim-trixie", PYTHON, False, []),
        # Only odd majors above: the highest there is.
        ("24-slim", NODE, True, ["25-slim"]),
        # An older release is never suggested, nor a lower version.
        ("20-trixie", NODE, True, ["24-trixie"]),
        ("20-slim", ["18-slim", "20-slim", "19-slim"], True, []),
        ("1.25", ["1.25", "1.27", "1.9", "1.27.1", "2", "1.28-alpine", "1.29-rc"], False, ["1.27"]),
        ("3.9", ["3.9", "3.10", "3.22", "3.22.1", "edge"], False, ["3.22"]),
        ("v1.2", ["v1.3", "1.4", "v1.10"], False, ["v1.10"]),
        ("20-slim", [], True, []),
    ],
)
def test_which_tags_are_picked(current: str, tags: list[str], even: bool, want: list[str]) -> None:
    assert image_tags.pick(current, tags, even_majors=even) == want


def test_pre_releases_and_other_shapes_are_never_picked() -> None:
    tags = ["26-rc-slim", "26.0.0-rc.1-slim", "26-beta-slim", "26-slim-dev", "v26-slim", "26-Slim"]
    assert image_tags.pick("20-slim", tags) == []
    assert image_tags.pick("3.12-slim-bookworm", ["3.15-rc-slim-bookworm"]) == []


def test_two_release_words_or_another_family_are_left_alone() -> None:
    assert image_tags.newest_release("20-bookworm", ["20-jammy", "20-alpine3.22"]) is None
    assert image_tags.newest_release("20-bookworm-alpine3.19", ["20-trixie-alpine3.19"]) is None
    assert image_tags.newest_release("20-slim", ["20-trixie-slim"]) is None
