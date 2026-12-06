"""Tests for the folders whose packages weren't read: the reader of a package.json's declared
packages and its caps, and the Inventory list that serves them (older scans give an empty list).
Uses: worker.jobs.code_lockfiles, app.services.inventory, tests.threat_fakes.
Used by: pytest.
"""

import json
from pathlib import Path

from sqlalchemy.orm import Session

from app.models import CheckResult
from app.schemas.inventory import PackagePage
from app.services import inventory
from tests.threat_fakes import add_app
from worker.jobs import code_lockfiles


def test_declared_packages_come_as_written(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"express": "^4.18.0", "dup": "1"},
                "optionalDependencies": {"fsevents": "~2.3.0", "dup": "2"},
                "devDependencies": {"vitest": ">=1 <3"},
            }
        )
    )
    assert code_lockfiles.declared(tmp_path) == [
        {"name": "express", "wanted": "^4.18.0", "dev": False},
        {"name": "dup", "wanted": "1", "dev": False},
        {"name": "fsevents", "wanted": "~2.3.0", "dev": False},
        {"name": "vitest", "wanted": ">=1 <3", "dev": True},
    ]


def test_unreadable_package_json_gives_nothing(tmp_path: Path) -> None:
    assert code_lockfiles.declared(tmp_path) == []
    (tmp_path / "package.json").write_text("{nope")
    assert code_lockfiles.declared(tmp_path) == []
    (tmp_path / "package.json").write_text("[1]")
    assert code_lockfiles.declared(tmp_path) == []
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": ["a"]}))
    assert code_lockfiles.declared(tmp_path) == []


def test_not_read_is_capped_and_keeps_true_counts(tmp_path: Path) -> None:
    deps = {f"p{i}": "1" for i in range(130)}
    (tmp_path / "svc").mkdir()
    (tmp_path / "svc" / "package.json").write_text(json.dumps({"dependencies": deps}))
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"a": "1"}}))
    got = code_lockfiles.not_read(tmp_path, [".", "svc"])
    assert got[0] == {
        "folder": ".",
        "packages": [{"name": "a", "wanted": "1", "dev": False}],
        "packages_total": 1,
    }
    assert len(got[1]["packages"]) == 100 and got[1]["packages_total"] == 130
    many = [f"f{i}" for i in range(60)]
    assert len(code_lockfiles.not_read(tmp_path, many)) == 50


def test_inventory_serves_the_newest_scans_list(db: Session) -> None:
    app = add_app(db, linked=True)
    assert inventory.dependencies(db, app)["not_read"] == []
    old = {"repo": "a/b"}
    db.add(CheckResult(app_id=app.id, source="code_scan", data=old))
    db.commit()
    assert inventory.dependencies(db, app)["not_read"] == []
    entry = {"folder": "mail", "packages": [{"name": "x", "wanted": "^1", "dev": True}]}
    db.add(CheckResult(app_id=app.id, source="code_scan", data={**old, "not_read": [entry]}))
    db.commit()
    page = PackagePage.model_validate(inventory.dependencies(db, app))
    assert page.not_read[0].folder == "mail"
    assert page.not_read[0].packages[0].dev is True
