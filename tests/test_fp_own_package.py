"""Dependency findings on the wrong package: the project's own crate, module or package is never
matched against advisories, a version no requirements file states is not reported, a Go advisory
that names its packages is rated lower when the code imports the module but none of them, and a
Rust path segment is not a crate (`openssl::rsa` is not the `rsa` crate). Each has the twin that
must still be reported: a real dependency hole in the app's own lockfile.

Uses: worker.jobs.code_deps, worker.jobs.code_deps_files, worker.jobs.code_reach.
Used by: `pytest`.
"""

import json
from pathlib import Path
from typing import Any

from core.findings import Severity
from worker.jobs import code_deps, code_deps_files, code_reach

REPO = "me/shop"


def _report(root: Path, lockfile: str, *packages: tuple[str, str, str, str]) -> dict[str, Any]:
    """An OSV-Scanner report: (name, version, ecosystem, CVSS score) per vulnerable package."""
    rows = []
    for n, (name, version, eco, score) in enumerate(packages):
        vuln = {"id": f"GHSA-aaaa-bbbb-ccc{n}", "summary": "bad"}
        rows.append(
            {
                "package": {"name": name, "version": version, "ecosystem": eco},
                "vulnerabilities": [vuln],
                "groups": [{"ids": [vuln["id"]], "max_severity": score}],
            }
        )
    return {"results": [{"source": {"path": str(root / lockfile)}, "packages": rows}]}


def _names(findings: list[Any]) -> list[str]:
    return [f.evidence["package"] for f in findings]


CARGO_LOCK = """version = 4

[[package]]
name = "shop"
version = "1.0.0"
dependencies = ["rsa"]

[[package]]
name = "shop-macros"
version = "0.1.0"

[[package]]
name = "rsa"
version = "0.9.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""


def test_the_projects_own_crate_is_not_matched_against_advisories(tmp_path: Path) -> None:
    (tmp_path / "Cargo.lock").write_text(CARGO_LOCK, encoding="utf-8")
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "shop"\nversion = "1.0.0"\n', "utf-8")
    report = _report(
        tmp_path,
        "Cargo.lock",
        ("shop", "1.0.0", "crates.io", "8.3"),
        ("shop-macros", "0.1.0", "crates.io", "7.5"),
        ("rsa", "0.9.10", "crates.io", "5.9"),
    )
    left_out: dict[str, int] = {}
    found = code_deps.osv_findings(report, REPO, str(tmp_path), None, left_out)
    # The dangerous twin: the real dependency in the same lockfile is still reported.
    assert _names(found) == ["rsa"] and found[0].severity == Severity.medium
    assert left_out == {code_deps.OWN: 2}


def test_own_names_per_ecosystem(tmp_path: Path) -> None:
    root = str(tmp_path)
    (tmp_path / "go.mod").write_text("module example.com/shop/v2\n\ngo 1.24\n", "utf-8")
    assert code_deps_files.own_packages(root, "go.mod", "Go") == {"example.com/shop/v2"}
    lock = {
        "name": "shop",
        "packages": {
            "": {"name": "shop"},
            "packages/ui": {"name": "@shop/ui"},
            "node_modules/left-pad": {"version": "1.3.0"},
            "node_modules/@shop/ui": {"link": True},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), "utf-8")
    assert code_deps_files.own_packages(root, "package-lock.json", "npm") == {"shop", "@shop/ui"}
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "Shop_Api"\n', "utf-8")
    assert code_deps_files.own_packages(root, "uv.lock", "PyPI") == {"shop-api"}
    # No file to read, or another kind of package: nothing is "ours", so nothing is dropped.
    assert code_deps_files.own_packages(root, "sub/Cargo.lock", "crates.io") == set()
    assert code_deps_files.own_packages(root, "pom.xml", "Maven") == set()


def test_a_dependency_with_the_projects_name_elsewhere_is_reported(tmp_path: Path) -> None:
    """Only the files beside the lockfile say what is the project's own."""
    (tmp_path / "package.json").write_text('{"name": "shop", "dependencies": {"left-pad": "1"}}')
    report = _report(tmp_path, "package-lock.json", ("left-pad", "1.3.0", "npm", "9.8"))
    (f,) = code_deps.osv_findings(report, REPO, str(tmp_path))
    assert f.severity == Severity.critical


REQUIREMENTS = """# dev tools
apprise==2.2.0
Django[argon2]==6.1.3  # the framework
types-Markdown
-r base.txt
"""


def test_a_version_no_requirements_file_states_is_not_reported(tmp_path: Path) -> None:
    (tmp_path / "requirements-dev.txt").write_text(REQUIREMENTS, encoding="utf-8")
    (tmp_path / "base.txt").write_text("pycurl==7.45.0 \\\n    --hash=sha256:00\n", "utf-8")
    report = _report(
        tmp_path,
        "requirements-dev.txt",
        ("requests", "2.9.2", "PyPI", "7.5"),  # named by no file: filled in by the scanner
        ("types-markdown", "3.6.0", "PyPI", "7.5"),  # named, with no version
        ("apprise", "1.0.0", "PyPI", "7.5"),  # named, at another version
        ("django", "6.1.3", "PyPI", "9.8"),  # pinned here, name written another way
        ("pycurl", "7.45.0", "PyPI", "5.0"),  # pinned in the file this one includes
    )
    left_out: dict[str, int] = {}
    found = code_deps.osv_findings(report, REPO, str(tmp_path), None, left_out)
    assert _names(found) == ["django", "pycurl"]  # the dangerous twin: what is pinned is reported
    assert found[0].severity == Severity.critical
    assert left_out == {code_deps.NOT_STATED: 3}


def test_only_a_requirements_file_we_could_read_drops_anything(tmp_path: Path) -> None:
    stated = code_deps_files.stated
    root = str(tmp_path)
    assert stated(root, "requirements.txt", "PyPI", "requests", "2.9.2")  # no such file
    assert stated(root, "poetry.lock", "PyPI", "requests", "2.9.2")  # a real lockfile
    assert stated(root, "package-lock.json", "npm", "left-pad", "1.3.0")
    (tmp_path / "requirements.txt").write_text("-r missing.txt\nrequests==2.31\n", "utf-8")
    assert stated(root, "requirements.txt", "PyPI", "requests", "2.31.0")
    assert stated(root, "requirements.txt", "PyPI", "urllib3", "1.0")  # missing.txt may state it


def _go_report(root: Path, paths: list[str]) -> dict[str, Any]:
    report = _report(root, "go.mod", ("golang.org/x/crypto", "0.31.0", "Go", "7.5"))
    affected = {
        "package": {"name": "golang.org/x/crypto", "ecosystem": "Go"},
        "ecosystem_specific": {"imports": [{"path": p, "symbols": ["Read"]} for p in paths]},
    }
    report["results"][0]["packages"][0]["vulnerabilities"][0]["affected"] = [affected]
    return report


def _go_file(*imports: str) -> str:
    lines = "".join(f'\t"{path}"\n' for path in imports)
    return f"package main\n\nimport (\n{lines})\n"


def test_a_go_advisory_about_a_package_the_code_doesnt_import_is_lower(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/shop\n", "utf-8")
    (tmp_path / "main.go").write_text(
        _go_file("golang.org/x/crypto/bcrypt", "golang.org/x/crypto/acme/autocert"), "utf-8"
    )
    reach = code_reach.read(tmp_path, [], [])
    found = code_deps.osv_findings(
        _go_report(tmp_path, ["golang.org/x/crypto/openpgp"]), REPO, str(tmp_path)
    )
    assert found[0].evidence["advisory_packages"] == ["golang.org/x/crypto/openpgp"]
    (f,) = code_reach.rank(found, reach)
    assert f.severity == Severity.medium  # critical by score, one step lower
    assert f.evidence["code_use"] == "imported" and f.evidence["lowered"] == code_reach.OTHER_PART
    assert "not the package the advisory is about (golang.org/x/crypto/openpgp)" in (
        f.summary or ""
    )
    assert f.check_id == found[0].check_id and f.location == found[0].location  # the same row


def test_a_go_advisory_about_a_package_the_code_imports_keeps_its_rating(tmp_path: Path) -> None:
    """The dangerous twin, three ways: the named package is imported, something below it is,
    or the advisory names no package at all."""
    (tmp_path / "main.go").write_text(
        _go_file("golang.org/x/crypto/bcrypt", "golang.org/x/crypto/ssh/agent"), "utf-8"
    )
    reach = code_reach.read(tmp_path, [], [])
    for paths in (["golang.org/x/crypto/bcrypt"], ["golang.org/x/crypto/ssh"], []):
        found = code_deps.osv_findings(_go_report(tmp_path, paths), REPO, str(tmp_path))
        (f,) = code_reach.rank(found, reach)
        assert f.severity == Severity.critical and "lowered" not in f.evidence, paths
        assert "Your code imports this in 1 file." in (f.summary or "")


RUST = """use openssl::rsa::Rsa;
use openssl::{pkey::PKey, rsa::{Padding, Rsa as R}};
use {serde::Serialize, tokio::sync::Mutex};
pub(crate) use crate::rsa::helper;

fn main() {
    let key = openssl::rsa::Rsa::generate(2048);
    let n = ring::digest::digest(&ring::digest::SHA256, b"x");
    let v: Vec<base64::DecodeError> = Vec::new();
}
"""


def test_a_rust_path_segment_is_not_a_crate(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.rs").write_text(RUST, encoding="utf-8")
    reach = code_reach.read(tmp_path, [], [])
    # openssl::rsa is a module of openssl: the rsa crate is not imported here.
    assert reach.use_of("crates.io", "rsa")["code_use"] == "none"
    assert reach.use_of("crates.io", "pkey")["code_use"] == "none"
    for crate in ("openssl", "serde", "tokio", "ring", "base64"):
        assert reach.use_of("crates.io", crate)["code_use"] == "imported", crate
    # The twin: a file that does use the rsa crate, as a `use` or as a plain path.
    (tmp_path / "src" / "keys.rs").write_text("use rsa::RsaPrivateKey;\n", encoding="utf-8")
    (tmp_path / "src" / "sign.rs").write_text(
        "fn f() { let k = rsa::pkcs1v15::sign(); }\n", "utf-8"
    )
    use = code_reach.read(tmp_path, [], []).use_of("crates.io", "rsa")
    assert use["code_use"] == "imported" and use["imported_files"] == 2
