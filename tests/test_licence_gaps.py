"""Tests for packages whose lockfile names no licence: they are counted as not known per ecosystem
(never guessed), a registry's stored answer for the exact version fills in for npm and PyPI and
says where it came from (an answer for another version never does), a copyleft finding from it
carries that note, a pass says how many packages it doesn't cover, and the Inventory shows the
registry's licence for the version in use, only where the SBOM has none.

Uses: worker.jobs (licence_gaps, code_licenses), app.models, tests.test_inventory_api (its SBOM
helpers). Used by: pytest.
"""

from typing import Any

from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import PackageLatest
from tests.test_inventory_api import admin, by_name, item, store_sbom
from tests.threat_fakes import add_app
from worker.jobs import code_licenses, licence_gaps

REPO = "me/shop"
ROOT, PNPM, UV, GO = "root", "lock-pnpm", "lock-uv", "lock-go"


def lib(purl: str, licence: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {"bom-ref": purl, "type": "library", "purl": purl}
    if licence:
        out["licenses"] = [{"license": {"id": licence}}]
    return out


def lock(ref: str, name: str) -> dict[str, Any]:
    return {"bom-ref": ref, "type": "application", "name": name}


SBOM: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "metadata": {"component": {"bom-ref": ROOT, "type": "application", "name": REPO}},
    "components": [
        lock(PNPM, "web/pnpm-lock.yaml"),
        lock(UV, "uv.lock"),
        lock(GO, "go.mod"),
        lib("pkg:npm/react@19.0.0"),
        lib("pkg:npm/%40acme/charts@2.1.0"),
        lib("pkg:npm/own-fork@1.0.0", "MIT"),
        lib("pkg:pypi/psycopg2@2.9.9"),
        lib("pkg:pypi/internal-tools@0.3.0"),
        lib("pkg:golang/github.com/gin-gonic/gin@v1.10.0"),
        lib("pkg:golang/golang.org/x/net@v0.30.0"),
        lib("pkg:generic/odd@1"),
    ],
    "dependencies": [
        {"ref": ROOT, "dependsOn": [PNPM, UV, GO]},
        {"ref": PNPM, "dependsOn": ["pkg:npm/react@19.0.0", "pkg:npm/own-fork@1.0.0"]},
        {"ref": "pkg:npm/react@19.0.0", "dependsOn": ["pkg:npm/%40acme/charts@2.1.0"]},
        {"ref": UV, "dependsOn": ["pkg:pypi/psycopg2@2.9.9", "pkg:pypi/internal-tools@0.3.0"]},
        {"ref": GO, "dependsOn": ["pkg:golang/github.com/gin-gonic/gin@v1.10.0"]},
    ],
}
KNOWN = {
    ("npm", "react"): {"19.0.0": "MIT"},
    ("npm", "@acme/charts"): {"2.1.0": "GPL-3.0-only"},
    ("PyPI", "psycopg2"): {"2.9.9": "LGPL with exceptions"},
    # never stored for Go; nothing may rely on it
    ("Go", "github.com/gin-gonic/gin"): {"v1.10.0": "MIT"},
}


def test_without_an_answer_every_gap_is_counted_and_nothing_is_guessed() -> None:
    gaps = licence_gaps.read(SBOM, {})
    assert gaps.entries == []
    assert gaps.packages == 8
    assert gaps.unknown == {"npm": 2, "PyPI": 2, "Go": 2, "other": 1}
    assert gaps.note() == (
        "Licence not known for 7 of 8 packages (Go 2, PyPI 2, npm 2, other 1): their lockfiles "
        "name none, so this result says nothing about them."
    )


def test_a_registry_answer_fills_in_and_keeps_its_lockfile() -> None:
    known = {k: v for k, v in KNOWN.items() if k[0] != "Go"}
    gaps = licence_gaps.read(SBOM, known)
    assert gaps.unknown == {"PyPI": 1, "Go": 2, "other": 1}
    assert {(e["package"], e["version"], e["license"], e["file"]) for e in gaps.entries} == {
        ("react", "19.0.0", "MIT", "web/pnpm-lock.yaml"),
        ("@acme/charts", "2.1.0", "GPL-3.0-only", "web/pnpm-lock.yaml"),  # below react
        ("psycopg2", "2.9.9", "LGPL with exceptions", "uv.lock"),
    }
    assert all(e["source"] == code_licenses.FROM_REGISTRY for e in gaps.entries)


def test_an_answer_for_another_version_is_never_used() -> None:
    """The newest version's licence says nothing about the one in the lockfile."""
    known = {
        ("npm", "react"): {"20.0.0": "AGPL-3.0-or-later"},
        ("npm", "@acme/charts"): {"2.1.0": "GPL-3.0-only", "3.0.0": "MIT"},
        ("PyPI", "psycopg2"): {"3.0.0": "LGPL with exceptions"},
    }
    gaps = licence_gaps.read(SBOM, known)
    assert [(e["package"], e["version"], e["license"]) for e in gaps.entries] == [
        ("@acme/charts", "2.1.0", "GPL-3.0-only")
    ]
    assert gaps.unknown == {"npm": 1, "PyPI": 2, "Go": 2, "other": 1}
    found = code_licenses.license_findings(gaps.entries, REPO, [], [])
    assert [f.location for f in found] == ["me/shop#license:GPL-3.0-only"]


def test_every_licence_known_means_no_note() -> None:
    doc = {"components": [lib("pkg:npm/a@1", "MIT"), lib("pkg:npm/b@1", "ISC")]}
    gaps = licence_gaps.read(doc, {})
    assert gaps.unknown == {} and gaps.note() == "" and gaps.packages == 2
    assert licence_gaps.read(None, KNOWN).packages == 0  # no SBOM: nothing to say


def test_a_copyleft_finding_from_the_registry_says_so_and_respects_the_scope() -> None:
    gaps = licence_gaps.read(SBOM, KNOWN)
    lockfile = {
        "file": "package-lock.json",
        "package": "gpl-chart",
        "version": "1.0.0",
        "license": "GPL-3.0-only",
    }
    found = code_licenses.license_findings([lockfile, *gaps.entries], REPO, [], [])
    out = {f.location: f for f in found}
    gpl = out["me/shop#license:GPL-3.0-only"]
    assert gpl.check_id == "code.license.strong" and gpl.severity == "medium"
    assert gpl.evidence["packages"] == [
        "@acme/charts 2.1.0 (web/pnpm-lock.yaml, licence from the registry)",
        "gpl-chart 1.0.0 (package-lock.json)",
    ]
    assert gpl.evidence["from_registry"] == 1 and gpl.evidence["package_count"] == 2
    assert "For 1 of them the lockfile names no licence" in gpl.summary
    assert "for the exact version you use" in gpl.summary
    assert "newest version" not in gpl.summary and "not legal advice" in gpl.summary
    weak = out["me/shop#license:LGPL with exceptions"]
    assert weak.check_id == "code.license.weak" and weak.severity == "info"
    assert all(f.severity != "critical" for f in found)
    scoped = code_licenses.license_findings(gaps.entries, REPO, [], ["web"])
    assert [f.location for f in scoped] == ["me/shop#license:LGPL with exceptions"]
    plain = code_licenses.license_findings([lockfile], REPO, [], [])[0]
    assert "from_registry" not in plain.evidence and "registry" not in plain.summary


def test_a_pass_says_what_it_does_not_cover() -> None:
    gaps = licence_gaps.read(SBOM, {})
    passed = code_licenses.passed_items([], gaps.unknown_total, gaps.note())
    # The title is all a report shows of a pass, so the count is in it.
    assert [p.title for p in passed] == [
        "No dependencies under a strong copyleft licence found, licence not known for 7 packages",
        "No dependencies under a weak copyleft licence found, licence not known for 7 packages",
    ]
    assert all(p.summary == gaps.note() and p.severity == "ok" for p in passed)
    plain = code_licenses.passed_items([])
    assert plain[0].title == "No dependencies under a strong copyleft licence found"
    assert all(p.summary == "" for p in plain)
    assert code_licenses.passed_items([], 1)[0].title.endswith("not known for 1 package")


def test_the_long_names_registries_use_are_classified() -> None:
    assert code_licenses.classify("GNU General Public License v3 (GPLv3)") == "strong"
    assert code_licenses.classify("GNU Affero General Public License v3") == "strong"
    assert code_licenses.classify("Mozilla Public License 2.0 (MPL 2.0)") == "weak"
    assert code_licenses.classify("GNU Library or Lesser General Public License (LGPL)") == "weak"
    assert code_licenses.classify("MIT License AND Mozilla Public License 2.0 (MPL 2.0)") == "weak"
    assert code_licenses.classify("MIT License") is None


def test_inventory_shows_the_registry_licence_only_where_the_sbom_has_none(db: Session) -> None:
    app = add_app(db, linked=True)
    doc = {
        "bomFormat": "CycloneDX",
        "components": [lib("pkg:npm/next@14.0.0", "MIT"), lib("pkg:npm/sharp@0.33.0")],
    }
    store_sbom(db, app.id, doc)
    for name, version in (("next", "14.0.0"), ("sharp", "0.33.0"), ("private", "1.0.0")):
        item(db, app.id, name, version)
    # The newest version's licence (GPL here) is never shown for the version in use.
    known = (
        ("next", {"14.0.0": "GPL-3.0-only"}),
        ("sharp", {"0.33.0": "Apache-2.0", "99.0.0": "GPL-3.0-only"}),
        ("private", {}),
    )
    for name, licences in known:
        db.add(
            PackageLatest(
                ecosystem="npm",
                name=name,
                latest="99.0.0",
                license="GPL-3.0-only",
                licences=licences,
                checked_at=utcnow(),
            )
        )
    db.commit()
    rows = by_name(admin().get(f"/api/apps/{app.id}/inventory/dependencies").json())
    assert (rows["next"]["licence"], rows["next"]["licence_from_registry"]) == ("MIT", False)
    assert (rows["sharp"]["licence"], rows["sharp"]["licence_from_registry"]) == (
        "Apache-2.0",
        True,
    )
    assert (rows["private"]["licence"], rows["private"]["licence_from_registry"]) == ("", False)
