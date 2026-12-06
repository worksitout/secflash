"""Packages of a folder with a package.json and no lockfile (score round 4: Juice Shop pins
sanitize-html, express-jwt and jsonwebtoken and ships no lockfile): a lockfile is written in the
work folder from the ranges, OSV-Scanner's answer is named by the package.json and marked with
how the version was resolved, and a range read by its lowest version is rated info. A folder
with a lockfile gets nothing from here. OSV-Scanner itself is faked.

Uses: worker.jobs.code_deps_ranges, code_lockfiles, tests/fixtures/code_scan/osv.json.
Used by: pytest.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from core.findings import Severity
from worker.jobs import code_deps_ranges as ranges
from worker.jobs import code_lockfiles

OSV = Path(__file__).parent / "fixtures" / "code_scan" / "osv.json"


@pytest.mark.parametrize(
    ("wanted", "got"),
    [
        ("1.4.2", ("1.4.2", ranges.PINNED)),
        ("=0.1.3", ("0.1.3", ranges.PINNED)),
        ("v2.0.0-beta.1", ("2.0.0-beta.1", ranges.PINNED)),
        ("^4.17.15", ("4.17.15", ranges.RANGE)),
        ("~1.2.3", ("1.2.3", ranges.RANGE)),
        (">=1.0.0 <2.0.0", ("1.0.0", ranges.RANGE)),
        ("latest", None),
        ("*", None),
        ("1.x", None),
        ("^1.0.0 || ^2.0.0", None),
        ("github:me/lib#v1.0.0", None),
        ("file:../lib", None),
    ],
)
def test_what_a_range_resolves_to(wanted: str, got: tuple[str, str] | None) -> None:
    assert ranges.resolve(wanted) == got


def _repo(root: Path) -> None:
    (root / "package.json").write_text(
        json.dumps(
            {
                "name": "shop",
                "dependencies": {"lodash": "4.17.15", "express": "latest"},
                "devDependencies": {"left-pad": "^1.3.0"},
            }
        ),
        encoding="utf-8",
    )
    (root / "frontend").mkdir()
    (root / "frontend" / "package.json").write_text(
        json.dumps({"name": "shop-ui", "dependencies": {"lodash": "^4.17.15"}}), encoding="utf-8"
    )
    (root / "locked").mkdir()
    (root / "locked" / "package.json").write_text(
        json.dumps({"dependencies": {"lodash": "4.17.15"}}), encoding="utf-8"
    )
    (root / "locked" / "package-lock.json").write_text("{}", encoding="utf-8")


def _answer(dest: Path) -> dict[str, Any]:
    """OSV-Scanner's report for the written lockfiles: lodash 4.17.15 has holes."""
    lodash = json.loads(OSV.read_text(encoding="utf-8"))["results"][0]["packages"][0]
    return {
        "results": [
            {"source": {"path": str(dest / rel / ranges.LOCK), "type": "lockfile"},
             "packages": [lodash]}
            for rel in (".", "frontend")
        ]
    }  # fmt: skip


def test_folders_without_a_lockfile_are_read_from_their_ranges(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _repo(repo)
    folders = code_lockfiles.missing(repo, [], [])
    assert folders == [".", "frontend"]
    work = tmp_path / "work"
    calls: list[list[str]] = []

    def run(cmd: list[str]) -> str:
        calls.append(cmd)
        return json.dumps(_answer(work / "unlocked"))

    found, said = ranges.scan("me/shop", repo, folders, work, run)
    assert said == "3 packages read from package.json ranges (no lockfile)"
    assert calls and calls[0][-1] == str(work / "unlocked")
    written = json.loads((work / "unlocked" / ranges.LOCK).read_text(encoding="utf-8"))
    assert written["packages"]["node_modules/lodash"] == {"version": "4.17.15"}
    assert written["packages"]["node_modules/left-pad"] == {"version": "1.3.0", "dev": True}
    assert "node_modules/express" not in written["packages"]  # "latest" names no version
    assert not (repo / ranges.LOCK).exists()  # nothing is written into the repo
    rows = {(f.location, f.evidence["resolved_from"], f.severity) for f in found}
    pinned = {r for r in rows if r[0] == "me/shop/package.json#npm:lodash"}
    assert pinned and all(r[1] == ranges.PINNED and r[2] != Severity.info for r in pinned)
    ranged = {r for r in rows if r[0] == "me/shop/frontend/package.json#npm:lodash"}
    assert ranged and all(r[1] == ranges.RANGE and r[2] == Severity.info for r in ranged)
    for f in found:
        assert f.evidence["lockfile"] in ("package.json", "frontend/package.json")
        assert "no lockfile" in (f.summary or "")


def test_nothing_to_resolve_runs_nothing(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"a": "latest", "b": "git+https://x.test/b.git"}}),
        encoding="utf-8",
    )

    def run(cmd: list[str]) -> str:
        raise AssertionError("OSV-Scanner should not run")

    assert ranges.scan("me/shop", tmp_path, ["."], tmp_path / "work", run) == ([], "")
