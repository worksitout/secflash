"""Which newer tags of a base image are worth reading: pure functions over a tag and the list of
tags its registry has, no network. A tag is read as <version>[-<suffix>] (20-slim,
20.11.1-alpine3.19, 3.12-slim-bookworm). At most two are picked: the same version on the newest
release of the operating system the suffix names, and the highest version with the same suffix.
Uses: re. Used by: worker.jobs.cloud_setup.images, tests/test_cloud_setup_image_tags.py.
"""

import re
from dataclasses import dataclass

MAX_PICKS = 2
# Oldest first. A release missing here only means no "newer release" is suggested for it.
DEBIAN = ("jessie", "stretch", "buster", "bullseye", "bookworm", "trixie", "forky")
UBUNTU = ("trusty", "xenial", "bionic", "focal", "jammy", "noble")
_TAG = re.compile(r"(v?)(\d{1,8}(?:\.\d{1,8}){0,3})(?:-([A-Za-z0-9_.-]+))?")
_ALPINE = re.compile(r"alpine(\d{1,3})\.(\d{1,3})")
# A pre-release word at the start of a suffix word: rc, rc1, beta.2; not "devel" or "precise".
_EARLY = re.compile(
    r"(?:^|[-._])(?:rc|beta|alpha|nightly|dev|preview|pre|canary|snapshot)(?![a-z])"
)


@dataclass(frozen=True)
class Tag:
    prefix: str  # "v" or ""
    version: tuple[int, ...]
    suffix: str  # "slim-bookworm", "" when there is none


def parse(tag: str) -> Tag | None:
    """A tag as version and suffix, or None for latest, a name with no version, a pre-release or
    anything else that isn't dotted numbers with an optional suffix."""
    found = _TAG.fullmatch(tag or "")
    if found is None:
        return None
    suffix = found[3] or ""
    if _EARLY.search(suffix.lower()):
        return None
    return Tag(found[1], tuple(int(n) for n in found[2].split(".")), suffix)


def release(word: str) -> tuple[str, tuple[int, ...]] | None:
    """The operating system release one word of a suffix names, as (family, order), or None."""
    for family, names in (("debian", DEBIAN), ("ubuntu", UBUNTU)):
        if word in names:
            return family, (names.index(word),)
    alpine = _ALPINE.fullmatch(word)
    return ("alpine", (int(alpine[1]), int(alpine[2]))) if alpine else None


def _shape(suffix: str) -> tuple[tuple[str, ...], str, tuple[int, ...]] | None:
    """A suffix with its one release word taken out: (the words, with "" where the release was;
    the family; the release's order). None when it names no release, or more than one."""
    words = suffix.split("-")
    named = [(at, found) for at, w in enumerate(words) if (found := release(w)) is not None]
    if len(named) != 1:
        return None
    at, (family, order) = named[0]
    return (*words[:at], "", *words[at + 1 :]), family, order


def newest_release(current: str, tags: list[str]) -> str | None:
    """The same version on the newest release of the operating system the suffix names, when the
    registry has one newer than the current. None for a plain suffix (slim, alpine, none): that
    tag already follows the newest release."""
    mine = parse(current)
    shape = _shape(mine.suffix) if mine else None
    if mine is None or shape is None:
        return None
    best: tuple[tuple[int, ...], str] | None = None
    for tag in tags:
        other = parse(tag)
        if other is None or (other.prefix, other.version) != (mine.prefix, mine.version):
            continue
        theirs = _shape(other.suffix)
        if theirs is None or theirs[:2] != shape[:2] or theirs[2] <= shape[2]:
            continue
        if best is None or theirs[2] > best[0]:
            best = (theirs[2], tag)
    return best[1] if best else None


def newest_version(current: str, tags: list[str], even_majors: bool = False) -> str | None:
    """The highest version with the identical suffix and as many version parts, when it is higher
    than the current. even_majors (Node, whose even majors are the long-term ones): the highest
    even major when there is one, else the highest."""
    mine = parse(current)
    if mine is None:
        return None
    higher: list[tuple[tuple[int, ...], str]] = []
    for tag in tags:
        other = parse(tag)
        if (
            other is not None
            and (other.prefix, other.suffix) == (mine.prefix, mine.suffix)
            and len(other.version) == len(mine.version)
            and other.version > mine.version
        ):
            higher.append((other.version, tag))
    if even_majors:
        higher = [h for h in higher if h[0][0] % 2 == 0] or higher
    return max(higher)[1] if higher else None


def pick(current: str, tags: list[str], even_majors: bool = False) -> list[str]:
    """At most two tags to read next to the current one: the newest operating system release of
    the same version first, then the newest version. Empty for latest, no tag or a tag that isn't
    a version."""
    picks = (newest_release(current, tags), newest_version(current, tags, even_majors))
    out: list[str] = []
    for tag in picks:
        if tag and tag != current and tag not in out:
            out.append(tag)
    return out[:MAX_PICKS]
