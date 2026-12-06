"""A licence taken from the registry is the one of the version in the lockfile, never the newest
version's: a package that turned copyleft in a later version is not reported for an older one,
the copyleft version itself still is, and a version with no answer stays "not known". The
registry is asked by package name only. Every request is mocked.
Uses: respx, httpx, worker.jobs (threats.latest, licence_gaps, code_licenses), core.confidence.
Used by: `pytest`.
"""

from typing import Any

import httpx
import respx

from core.confidence import STRONG, assess
from core.findings import Severity
from worker.jobs import code_licenses, licence_gaps
from worker.jobs.threats import latest

NPM = "https://registry.npmjs.org"
PYPI = "https://pypi.org/pypi"
OLD, NEW = "1.0.40", "2.0.3"
DOC = {
    "name": "agent-parser",
    "versions": {
        OLD: {"version": OLD, "license": "MIT"},
        "1.0.41": {"version": "1.0.41"},
        NEW: {"version": NEW, "license": "AGPL-3.0-or-later"},
    },
}


def _sbom(version: str, purl: str = "pkg:npm/agent-parser") -> dict[str, Any]:
    ref = f"{purl}@{version}"
    return {
        "components": [
            {"bom-ref": "lock", "type": "application", "name": "yarn.lock"},
            {"bom-ref": ref, "type": "library", "purl": ref},
        ],
        "dependencies": [{"ref": "lock", "dependsOn": [ref]}],
    }


def _known(found: latest.Answer, used: set[str]) -> dict[tuple[str, str], dict[str, str]]:
    """What the daily check would store for the versions in use (latest._store)."""
    assert isinstance(found, latest.Found)
    kept = {v: lic for v, lic in found.licences.items() if v in used}
    if found.latest in used:
        kept[found.latest] = found.licence
    return {("npm", "agent-parser"): {v: lic for v, lic in kept.items() if lic}}


@respx.mock
def test_npm_is_asked_for_the_versions_in_use_by_name_only() -> None:
    newest = respx.get(f"{NPM}/agent-parser/latest").respond(
        json={"version": NEW, "license": "AGPL-3.0-or-later"}
    )
    whole = respx.get(f"{NPM}/agent-parser").respond(json=DOC)
    with httpx.Client() as client:
        found = latest.read_npm(client, "agent-parser", {OLD, "1.0.41", "9.9.9", NEW})
    assert found == latest.Found(NEW, "AGPL-3.0-or-later", {OLD: "MIT", "1.0.41": "", "9.9.9": ""})
    for route in (newest, whole):
        url = str(route.calls.last.request.url)
        assert OLD not in url and NEW not in url
        assert route.calls.last.request.content == b""
    # Nothing but the newest version in use: the whole document is not asked for.
    with httpx.Client() as client:
        assert latest.read_npm(client, "agent-parser", {NEW}).licences == {}
        assert latest.read_npm(client, "agent-parser").licences == {}
    assert whole.call_count == 1


@respx.mock
def test_an_older_version_is_not_reported_for_the_newest_versions_licence() -> None:
    respx.get(f"{NPM}/agent-parser/latest").respond(
        json={"version": NEW, "license": "AGPL-3.0-or-later"}
    )
    respx.get(f"{NPM}/agent-parser").respond(json=DOC)
    with httpx.Client() as client:
        known = _known(latest.read_npm(client, "agent-parser", {OLD}), {OLD})
    assert known == {("npm", "agent-parser"): {OLD: "MIT"}}
    gaps = licence_gaps.read(_sbom(OLD), known)
    assert [(e["version"], e["license"]) for e in gaps.entries] == [(OLD, "MIT")]
    assert gaps.unknown == {}
    assert code_licenses.license_findings(gaps.entries, "me/shop", [], []) == []


@respx.mock
def test_the_copyleft_version_itself_is_still_reported() -> None:
    respx.get(f"{NPM}/agent-parser/latest").respond(
        json={"version": "3.0.0", "license": "MIT"}  # and a newer MIT version hides nothing
    )
    respx.get(f"{NPM}/agent-parser").respond(json=DOC)
    with httpx.Client() as client:
        known = _known(latest.read_npm(client, "agent-parser", {NEW}), {NEW})
    gaps = licence_gaps.read(_sbom(NEW), known)
    (f,) = code_licenses.license_findings(gaps.entries, "me/shop", [], [])
    assert f.check_id == "code.license.strong"
    assert f.severity == Severity.medium
    assert f.evidence["packages"] == [f"agent-parser {NEW} (yarn.lock, licence from the registry)"]
    assert "for the exact version you use" in (f.summary or "")
    got = assess(f.check_id, str(f.severity), f.evidence)
    assert got.level == STRONG
    assert got.reason == (
        "The public registry lists this licence for the exact version in the lockfile."
    )


def test_a_licence_from_the_packages_own_files_says_so() -> None:
    lockfile = {
        "file": "package-lock.json",
        "package": "gpl-chart",
        "version": "1.0.0",
        "license": "GPL-3.0-only",
    }
    (f,) = code_licenses.license_findings([lockfile], "me/shop", [], [])
    got = assess(f.check_id, str(f.severity), f.evidence)
    assert (got.level, got.reason) == (STRONG, "The licence is read from the package's own files.")
    registry = {**lockfile, "package": "other", "file": "yarn.lock", "source": "registry"}
    (f,) = code_licenses.license_findings([lockfile, registry], "me/shop", [], [])
    got = assess(f.check_id, str(f.severity), f.evidence)
    assert got.level == STRONG
    assert got.reason == (
        "Read from the packages' own files; for 1, from the public registry's entry for the "
        "exact version."
    )


@respx.mock
def test_a_version_with_no_answer_stays_unknown() -> None:
    respx.get(f"{NPM}/agent-parser/latest").respond(
        json={"version": NEW, "license": "AGPL-3.0-or-later"}
    )
    whole = respx.get(f"{NPM}/agent-parser").respond(500)
    with httpx.Client() as client:
        found = latest.read_npm(client, "agent-parser", {OLD})
        assert isinstance(found, latest.Found) and found.licences == {}  # asked again next time
        gaps = licence_gaps.read(_sbom(OLD), _known(found, {OLD}))
        assert gaps.entries == [] and gaps.unknown == {"npm": 1}
        # A document too big to read: answered with nothing, so it is not asked for daily.
        whole.respond(content=b'{"versions": {"' + b"x" * (latest.MAX_BYTES + 1) + b'": {}}}')
        assert latest.npm_version_licences(client, "agent-parser", [OLD]) == {OLD: ""}
        # A version the registry no longer lists.
        whole.respond(json={"versions": {}})
        assert latest.npm_version_licences(client, "agent-parser", [OLD]) == {OLD: ""}


@respx.mock
def test_pypi_names_the_newest_versions_licence_only() -> None:
    info = {"version": "3.1.0", "license": "GPL-3.0-only"}
    route = respx.get(f"{PYPI}/flask/json").respond(json={"info": info})
    with httpx.Client() as client:
        found = latest.read_pypi(client, "flask", {"1.0.0"})
    assert found == latest.Found("3.1.0", "GPL-3.0-only")
    assert "1.0.0" not in str(route.calls.last.request.url)
    # An older version in the lockfile: not known, and never the newest version's licence.
    older = licence_gaps.read(_sbom("1.0.0", "pkg:pypi/flask"), {})
    assert older.entries == [] and older.unknown == {"PyPI": 1}
    same = licence_gaps.read(
        _sbom("3.1.0", "pkg:pypi/flask"), {("PyPI", "flask"): {"3.1.0": "GPL-3.0-only"}}
    )
    assert [e["license"] for e in same.entries] == ["GPL-3.0-only"]
