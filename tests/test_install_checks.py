"""Tests for safe installs on the server, without the database: the look-alike matcher (separator
swaps, a dropped, added or swapped letter, scoped names, popular names never flagged, short names
by separators only, the shipped lists load), the verdict rules with fake facts (block malicious,
made-up and new or barely used look-alikes; ask look-alikes, new packages and versions, little use,
holes and install scripts only beside another warning; an unknown fact never blocks), the
registry facts from fake npm and PyPI answers (respx: only the registries and OSV are asked), and
check_all with its 24-hour cache.
Uses: worker.jobs.installs, app.mcptools.install_checks, tests.install_fakes, respx.
Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx

from app.mcptools import install_checks as ic
from tests import install_fakes as fake
from worker.jobs.installs import names, verdict
from worker.jobs.installs.facts import Facts, gather

NOW = datetime(2026, 11, 24, 12, tzinfo=UTC)
POP = names.Popular(
    "npm", ["react", "react-dom", "lodash", "lodash.merge", "axios", "express", "@types/node", "ms"]
)
PY = names.Popular("PyPI", ["requests", "python-dateutil", "numpy", "django"])


def days(n: float) -> datetime:
    return NOW - timedelta(days=n)


@pytest.mark.parametrize(
    ("name", "like"),
    [
        ("axois", "axios"),  # two letters swapped
        ("axio", "axios"),  # a dropped letter
        ("axiosx", "axios"),  # an added letter
        ("lodahs", "lodash"),
        ("lodash_merge", "lodash.merge"),  # a separator swap
        ("lodashmerge", "lodash.merge"),  # a dropped separator
        ("reakt-dom", "react-dom"),
        ("raect-dmo", "react-dom"),  # 9 characters: two edits still count
        ("@typess/node", "@types/node"),
        ("React", None),  # the popular name itself, in other case
        ("lodash", None),
        ("my-own-helper", None),
        ("mz", None),  # under 4 characters: separators only
        ("m-s", "ms"),
        ("expressjs-tools", None),
    ],
)
def test_lookalike_npm(name: str, like: str | None) -> None:
    assert names.lookalike("npm", name, POP) == like


def test_lookalike_pypi_follows_pypis_own_name_rules() -> None:
    assert names.lookalike("PyPI", "reqeusts", PY) == "requests"
    assert names.lookalike("PyPI", "python_dateutil", PY) is None  # the same name on PyPI
    assert names.lookalike("PyPI", "Python.DateUtil", PY) is None
    assert names.lookalike("PyPI", "pythondateutil", PY) == "python-dateutil"
    assert names.lookalike("PyPI", "numpyy", PY) == "numpy"
    assert names.lookalike("PyPI", "djang0", PY) == "django"


def test_the_most_downloaded_match_wins() -> None:
    both = names.Popular("npm", ["chalk", "chali"])
    assert names.lookalike("npm", "chaly", both) == "chalk"


def test_the_shipped_lists_load_and_hold_the_names_people_use() -> None:
    npm, pypi = names.popular("npm"), names.popular("PyPI")
    assert len(npm.rank) >= 4000 and len(pypi.rank) >= 4000
    for n in ("react", "lodash", "express", "@types/node", "axios"):
        assert n in npm, n
    for n in ("requests", "numpy", "django", "boto3", "python-dateutil"):
        assert n in pypi, n
    assert names.popular("Go").rank == {}


def test_within_counts_edits_in_a_band() -> None:
    assert names.within("abcd", "abdc", 1)  # a swap is one edit
    assert names.within("kitten", "sitting", 3) and not names.within("kitten", "sitting", 2)
    assert not names.within("abc", "abcdef", 2)


def npm_facts(**kw: Any) -> Facts:
    base: dict[str, Any] = {
        "exists": True,
        "version": "1.0.0",
        "version_exists": True,
        "first_published": days(900),
        "version_published": days(400),
        "releases": 30,
        "weekly_downloads": 2_000_000,
    }
    return Facts("npm", kw.pop("name", "thing"), **(base | kw))


def codes(f: Facts, answer: dict[str, Any] | None = None) -> tuple[str, list[str]]:
    said, reasons = verdict.decide(f, answer or {}, NOW)
    return said, [r.code for r in reasons]


def test_an_old_well_used_package_is_allowed_without_reasons() -> None:
    assert codes(npm_facts()) == ("allow", [])
    assert codes(npm_facts(install_scripts=["postinstall"])) == ("allow", [])


def test_block_rules() -> None:
    mal = {"malicious": True, "on_threat_list": ["MAL-2026-1"], "advisories": []}
    said, reasons = verdict.decide(npm_facts(), mal, NOW)
    assert said == "block" and "MAL-2026-1" in reasons[0].text
    said, reasons = verdict.decide(npm_facts(exists=False), {}, NOW)
    assert said == "block" and [r.code for r in reasons] == ["missing"]
    assert reasons[0].text == (
        "This package does not exist on npm; the name looks made up. Do not try other "
        "spellings; find the real package name."
    )
    new_lookalike = npm_facts(
        lookalike_of="axios", first_published=days(10), weekly_downloads=3_000
    )
    assert codes(new_lookalike)[0] == "block"
    quiet_lookalike = npm_facts(
        lookalike_of="axios", weekly_downloads=400, first_published=days(200), releases=3
    )
    assert codes(quiet_lookalike) == ("block", ["lookalike_new"])
    removed = npm_facts(version="0.0.1-security", removed_as_malicious=True)
    assert codes(removed)[0] == "block"


def test_ask_rules() -> None:
    young = {"first_published": days(200), "releases": 3}
    assert codes(npm_facts(lookalike_of="axios", weekly_downloads=20_000, **young)) == (
        "ask",
        ["lookalike"],
    )
    # Around for a year with five releases or more: a package of its own.
    assert codes(npm_facts(lookalike_of="axios", weekly_downloads=400)) == ("allow", [])
    # Used this much, a near name is a package of its own.
    assert codes(npm_facts(lookalike_of="axios", weekly_downloads=60_000)) == ("allow", [])
    assert codes(npm_facts(first_published=days(3), version_published=days(3)))[1] == [
        "new_package"
    ]
    assert codes(npm_facts(version_published=days(1))) == ("ask", ["new_version"])
    assert codes(npm_facts(version_published=days(4))) == ("allow", [])
    # A popular package that ships daily asks only on its first day.
    assert codes(npm_facts(popular=True, version_published=days(1))) == ("allow", [])
    assert codes(npm_facts(popular=True, version_published=days(0))) == ("ask", ["new_version"])
    assert codes(npm_facts(weekly_downloads=12)) == ("ask", ["low_use"])
    holes = {
        "version": "1.0.0",
        "advisories": [{"id": "GHSA-1", "malicious": False}],
        "lowest_fixing_version": "1.0.5",
    }
    said, reasons = verdict.decide(npm_facts(), holes, NOW)
    assert said == "ask" and "1.0.5 fixes it" in reasons[0].text


def test_older_malware_advisories_block_but_holes_mentioning_malicious_code_ask() -> None:
    old_malware = {"advisories": [{"id": "GHSA-5hxw", "summary": "opencv.js is malware"}]}
    said, reasons = verdict.decide(npm_facts(), old_malware, NOW)
    assert said == "block" and "GHSA-5hxw" in reasons[0].text
    hole = {"advisories": [{"id": "GHSA-1", "summary": "Pollution lets malicious code run"}]}
    assert codes(npm_facts(), hole) == ("ask", ["holes"])


def test_install_scripts_only_count_beside_another_warning() -> None:
    said, found = codes(npm_facts(weekly_downloads=12, install_scripts=["postinstall"]))
    assert said == "ask" and found == ["low_use", "install_scripts"]
    said, found = codes(npm_facts(exists=False, install_scripts=["install"]))
    assert said == "block"


def test_pypi_has_no_downloads_so_a_short_history_stands_in() -> None:
    young = Facts(
        "PyPI",
        "tiny",
        exists=True,
        version="0.1",
        releases=1,
        first_published=days(20),
        version_published=days(20),
    )
    assert codes(young) == ("ask", ["low_use"])
    old = Facts(
        "PyPI",
        "tiny",
        exists=True,
        version="0.1",
        releases=1,
        first_published=days(400),
        version_published=days(400),
    )
    assert codes(old) == ("allow", [])
    like = Facts(
        "PyPI",
        "reqeusts",
        exists=True,
        version="1.0",
        releases=2,
        first_published=days(200),
        version_published=days(200),
        lookalike_of="requests",
    )
    assert codes(like) == ("block", ["lookalike_new"])
    # Years old with two releases (PyPI's bunch, next to munch): asked, not blocked.
    like.first_published = like.version_published = days(4000)
    assert codes(like) == ("ask", ["lookalike"])


def test_a_registry_that_doesnt_answer_never_blocks() -> None:
    f = Facts("npm", "thing", problem="npm didn't answer (ConnectTimeout).")
    said, reasons = verdict.decide(f, {}, NOW)
    assert said == "allow" and reasons[0].code == "not_checked"


@respx.mock(assert_all_called=False)
def test_npm_facts_from_the_registry(respx_mock: respx.Router) -> None:
    fake.npm_package(
        respx_mock,
        "@acme/widget",
        now=NOW,
        versions={"1.0.0": 300, "1.1.0": 2},
        weekly=640,
        scripts={"postinstall": "node setup.js", "test": "jest"},
    )
    with httpx.Client() as client:
        f = gather(client, "npm", "@acme/widget", None)
    assert f.exists and f.version == "1.1.0" and f.releases == 2
    assert f.first_published == days(300) and f.version_published == days(2)
    assert f.weekly_downloads == 640 and f.install_scripts == ["postinstall"]
    pub = f.public(NOW)
    assert pub["age_days"] == 300 and pub["version_age_days"] == 2
    with httpx.Client() as client:
        older = gather(client, "npm", "@acme/widget", "1.0.0")
        missing_version = gather(client, "npm", "@acme/widget", "9.9.9")
    assert older.version_published == days(300)
    assert missing_version.exists and missing_version.version_exists is False


@respx.mock(assert_all_called=False)
def test_a_made_up_npm_name(respx_mock: respx.Router) -> None:
    fake.npm_missing(respx_mock, "reaction-helper-xyz")
    with httpx.Client() as client:
        f = gather(client, "npm", "reaction-helper-xyz", "1.0.0")
    assert f.exists is False and not f.problem


@respx.mock(assert_all_called=False)
def test_npm_placeholder_for_a_removed_package(respx_mock: respx.Router) -> None:
    fake.npm_package(
        respx_mock,
        "evil-thing",
        now=NOW,
        versions={"0.0.1-security": 30},
        description="security holding package",
    )
    with httpx.Client() as client:
        f = gather(client, "npm", "evil-thing", None)
    assert f.removed_as_malicious and verdict.decide(f, {}, NOW)[0] == "block"


@respx.mock(assert_all_called=False)
def test_pypi_facts(respx_mock: respx.Router) -> None:
    fake.pypi_package(respx_mock, "Some_Lib", now=NOW, releases={"1.0": 500, "1.1.0": 40})
    fake.pypi_missing(respx_mock, "not-a-real-lib")
    with httpx.Client() as client:
        f = gather(client, "PyPI", "Some_Lib", "1.1")
        gone = gather(client, "PyPI", "not-a-real-lib", None)
    assert f.exists and f.releases == 2 and f.first_published == days(500)
    assert f.version == "1.1.0" and f.version_published == days(40)  # 1.1 is 1.1.0
    assert f.weekly_downloads is None
    assert gone.exists is False


@respx.mock(assert_all_called=False)
def test_a_registry_error_is_a_problem_not_a_verdict(respx_mock: respx.Router) -> None:
    respx_mock.get(url__startswith="https://registry.npmjs.org/").mock(
        side_effect=httpx.ConnectTimeout("slow")
    )
    with httpx.Client() as client:
        f = gather(client, "npm", "thing", None)
    assert f.exists is None and "didn't answer" in f.problem


@respx.mock(assert_all_called=False)
def test_check_all_keeps_answers_for_a_day(respx_mock: respx.Router) -> None:
    fake.npm_package(respx_mock, "left-pad", now=NOW)
    fake.npm_missing(respx_mock, "left-padd-x")
    fake.osv_clean(respx_mock)
    clock = [1000.0]
    cache = ic.AnswerCache(clock=lambda: clock[0])
    wanted: list[tuple[str, str | None]] = [("left-pad", None), ("left-padd-x", None)]
    with httpx.Client() as client:
        rows = ic.check_all("npm", wanted, {}, client, cache, NOW)
        asked = respx_mock.calls.call_count
        again = ic.check_all("npm", wanted, {}, client, cache, NOW)
        assert respx_mock.calls.call_count == asked  # nothing asked twice
        clock[0] += ic.CACHE_S + 1
        ic.check_all("npm", wanted[:1], {}, client, cache, NOW)
        assert respx_mock.calls.call_count > asked  # a day later it asks again
    assert [r["verdict"] for r in rows] == ["allow", "block"]
    assert [r["cached"] for r in again] == [True, True]
    assert rows[1]["reasons"][0]["code"] == "missing"
    assert rows[0]["facts"]["weekly_downloads"] == 5_000_000
    assert {"advisories", "malicious", "lowest_fixing_version"} <= set(rows[0])
    # A name the threat list picked up since is asked again, and comes back malicious.
    listed = {"left-pad": ("", ["MAL-2026-9"])}
    with httpx.Client() as client:
        out = ic.check_all("npm", wanted[:1], listed, client, cache, NOW)
    assert out[0]["verdict"] == "block" and out[0]["cached"] is False


def test_the_cache_drops_the_oldest_past_its_size() -> None:
    cache = ic.AnswerCache(size=2)
    for n in ("a", "b", "c"):
        cache.put(("npm", n, ""), Facts("npm", n), {})
    assert cache.get(("npm", "a", "")) is None and cache.get(("npm", "c", "")) is not None
