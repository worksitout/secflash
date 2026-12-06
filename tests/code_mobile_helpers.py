"""Helpers for the mobile check tests: write a small repo into a temp folder, scan it, list what was
found as (kind, file) pairs and make a package.json.
Uses: worker.jobs.code_mobile. Used by: tests/test_code_mobile.py, tests/test_code_mobile_rules.py.
"""

import json
from pathlib import Path

from core.findings import FindingIn
from worker.jobs import code_mobile

FIXTURES = Path(__file__).parent / "fixtures" / "code_mobile"
REPO, SHA = "me/app", "abc123def4567890"


def write_repo(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def scan(root: Path, already: list[FindingIn] | None = None) -> code_mobile.MobileScan:
    return code_mobile.scan(root, REPO, SHA, [], [], already)


def kinds(res: code_mobile.MobileScan) -> set[tuple[str, str]]:
    return {(f.check_id.rsplit(".", 1)[-1], f.evidence["file"]) for f in res.findings}


def pkg(**deps: str) -> str:
    return json.dumps({"name": "app", "dependencies": deps})
