"""Package findings that were false: npm's empty placeholder for a removed package is not malware
(the code scan and the threat feed), while a real malicious version is still critical; and a
crate that only another crate needs is "couldn't tell", not "nothing imports it", while a crate
nothing in the app leads to still is. Ecosystems whose source is not read are never "not
imported".
Uses: worker.jobs (code_deps, code_reach, threats.match, threats.osv), core.confidence.
Used by: `pytest`.
"""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from core.confidence import PLAUSIBLE, STRONG, WEAK, assess
from core.findings import Category, FindingIn, Severity
from worker.jobs import code_deps, code_reach
from worker.jobs.threats import match
from worker.jobs.threats.osv import Advisory, Affected

REPO = "me/shop"
MAL = "MAL-2025-1"


def _report(*versions: str, name: str = "oldname") -> dict[str, Any]:
    advisory = {
        "id": MAL,
        "summary": f"Malicious code in {name} (npm)",
        "affected": [{"package": {"ecosystem": "npm", "name": name}}],
    }
    packages = [
        {
            "package": {"name": name, "version": v, "ecosystem": "npm"},
            "vulnerabilities": [advisory],
            "groups": [{"ids": [MAL]}],
        }
        for v in versions
    ]
    return {"results": [{"source": {"path": "/repo/yarn.lock"}, "packages": packages}]}


def test_npms_placeholder_for_a_removed_package_is_not_malware() -> None:
    (f,) = code_deps.osv_findings(_report("0.0.1-security"), REPO, "/repo")
    assert f.check_id == "code.dependency"
    assert f.severity == Severity.info
    assert f.title == "oldname is an empty placeholder npm put in place of a removed package"
    assert f.location == "me/shop/yarn.lock#npm:oldname~placeholder"
    assert f.evidence["ids"] == [MAL]
    assert "Remove oldname" in (f.fix or "")
    got = assess(f.check_id, str(f.severity), f.evidence)
    assert got.level == STRONG
    assert "placeholder" in got.reason


def test_a_real_malicious_version_is_still_critical() -> None:
    (f,) = code_deps.osv_findings(_report("1.0.3"), REPO, "/repo")
    assert f.check_id == "code.malicious"
    assert f.severity == Severity.critical
    assert f.title == "oldname 1.0.3 is a known malicious package"
    # Both in one lockfile: the real version is malware, the placeholder is its own info row.
    found = code_deps.osv_findings(_report("0.0.1-security", "1.0.3"), REPO, "/repo")
    by_id = {f.check_id: f for f in found}
    assert by_id["code.malicious"].severity == Severity.critical
    assert by_id["code.malicious"].evidence["version"] == "1.0.3"
    assert by_id["code.dependency"].severity == Severity.info


def test_the_placeholder_version_of_another_ecosystem_is_judged_as_before() -> None:
    report = _report("0.0.1-security")
    for pkg in report["results"][0]["packages"]:
        pkg["package"]["ecosystem"] = "PyPI"
    (f,) = code_deps.osv_findings(report, REPO, "/repo")
    assert f.check_id == "code.malicious"


def test_an_import_of_the_same_name_says_nothing_about_the_placeholder() -> None:
    """`http` is a Node built-in: importing it is not using the npm package of that name."""
    (f,) = code_deps.osv_findings(_report("0.0.1-security", name="http"), REPO, "/repo")
    reach = code_reach.Reach()
    reach.read_js("src/server.js", 'const http = require("http");\n', False)
    (ranked,) = code_reach.rank([f], reach)
    assert ranked == f
    assert "code_use" not in ranked.evidence


class _NoRows:
    def execute(self, _query: object) -> list[Any]:
        return []


@pytest.mark.parametrize(
    ("version", "kind", "hit"),
    [
        ("0.0.1-security", "malicious", False),
        ("1.0.3", "malicious", True),
        # An ordinary advisory is never skipped for the version's sake.
        ("0.0.1-security", "package", True),
    ],
)
def test_the_threat_feed_skips_the_placeholder_too(
    monkeypatch: pytest.MonkeyPatch, version: str, kind: str, hit: bool
) -> None:
    monkeypatch.setattr(match.osv, "query", lambda *_: {MAL})
    row = match.Row("app_sbom", 1, "npm", "oldname", version, "shipped")
    matcher = match.Matcher(_NoRows(), match.Stack([row]), None, datetime.now(UTC))  # type: ignore[arg-type]
    adv = Advisory(MAL, [], [], kind, "Malicious code", "critical", [Affected("npm", "oldname")])
    assert [h.row for h in matcher.hits(adv)] == ([row] if hit else [])


# --- crates only another crate needs --------------------------------------------------------------

CARGO_TOML = """[package]
name = "desk"
version = "0.1.0"

[dependencies]
shell = "2"
serde = "1"
"""
CARGO_LOCK = """version = 3

[[package]]
name = "desk"
version = "0.1.0"
dependencies = [
 "serde",
 "shell",
]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "shell"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "window-kit 0.18.0 (registry+https://github.com/rust-lang/crates.io-index)",
]

[[package]]
name = "window-kit"
version = "0.18.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = [
 "deep-sys",
]

[[package]]
name = "deep-sys"
version = "0.18.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "left-over"
version = "0.3.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""


def _desk(tmp_path: Path, main: str = "use shell::run;\nfn main() { run(); }\n") -> Any:
    root = tmp_path / "src-tauri"
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text(CARGO_TOML, encoding="utf-8")
    (root / "Cargo.lock").write_text(CARGO_LOCK, encoding="utf-8")
    (root / "src" / "main.rs").write_text(main, encoding="utf-8")
    return code_reach.read(tmp_path, [], [])


def _hole(package: str, ecosystem: str = "crates.io") -> Any:
    return FindingIn(
        check_id="code.dependency",
        category=Category.code,
        severity=Severity.critical,
        title=f"{package} has a known security hole",
        location=f"me/desk/src-tauri/Cargo.lock#{ecosystem}:{package}",
        summary="A hole.",
        evidence={
            "package": package,
            "version": "0.18.0",
            "ecosystem": ecosystem,
            "lockfile": "src-tauri/Cargo.lock",
        },
    )


def test_a_crate_only_another_crate_needs_is_not_called_unused(tmp_path: Path) -> None:
    reach = _desk(tmp_path)
    assert reach.use_of("crates.io", "shell")["code_use"] == "imported"
    for crate in ("window-kit", "deep-sys"):
        use = reach.use_of("crates.io", crate)
        assert use == {
            "code_use": "unknown",
            "code_use_why": "a crate your code uses needs it",
            "needed_by": ["shell"],
        }
    (f,) = code_reach.rank([_hole("deep-sys")], reach)
    got = assess(f.check_id, str(f.severity), f.evidence)
    assert got.level == PLAUSIBLE
    assert got.reason == (
        "Exact version in src-tauri/Cargo.lock; your code does not import it, but shell needs it."
    )
    assert (f.summary or "").endswith("Your code doesn't import it, but shell needs it.")
    # The rating is what it was when this was "not imported": critical stays capped at medium.
    assert f.severity == Severity.medium


def test_a_crate_nothing_in_the_app_leads_to_is_still_not_imported(tmp_path: Path) -> None:
    reach = _desk(tmp_path)
    assert reach.use_of("crates.io", "left-over") == {"code_use": "none"}
    (f,) = code_reach.rank([_hole("left-over")], reach)
    got = assess(f.check_id, str(f.severity), f.evidence)
    assert got.level == WEAK
    assert got.reason == "In src-tauri/Cargo.lock, but nothing in the app imports it."


def test_a_crate_the_app_lists_itself_is_judged_as_before(tmp_path: Path) -> None:
    reach = _desk(tmp_path)
    listed = reach.use_of("crates.io", "serde")  # in Cargo.toml, no file names it
    assert listed["code_use"] == "unknown" and "Cargo.toml lists it" in listed["code_use_why"]
    # The same from Cargo.lock alone, when no Cargo.toml was read.
    (tmp_path / "src-tauri" / "Cargo.toml").unlink()
    again = code_reach.read(tmp_path, [], [])
    assert "Cargo.toml lists it" in again.use_of("crates.io", "serde")["code_use_why"]
    assert again.use_of("crates.io", "deep-sys")["needed_by"] == ["shell"]


@pytest.mark.parametrize(
    "ecosystem",
    ["RubyGems", "Packagist", "Hex", "Maven", "NuGet", "Pub", "SwiftURL", "CocoaPods"],
)
def test_an_ecosystem_whose_source_is_not_read_is_never_not_imported(
    tmp_path: Path, ecosystem: str
) -> None:
    reach = _desk(tmp_path)
    assert reach.use_of(ecosystem, "some-package")["code_use"] == "unknown"
    (f,) = code_reach.rank([_hole("some-package", ecosystem)], reach)
    got = assess(f.check_id, str(f.severity), f.evidence)
    assert got.level == PLAUSIBLE
    assert "whether your code imports it is not known" in got.reason
    assert f.severity == Severity.critical
