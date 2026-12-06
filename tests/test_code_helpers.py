"""Helper code inside a repo that the path alone doesn't give away (worker.jobs.code_patterns.
helpers): a package's own scripts/ folder, a command-line tool and a build script are marked,
rated one step lower with a note, and weak in confidence; the look-alikes next to them (browser
scripts, a server that has a `bin`, a build folder's library file) are not.

Uses: worker.jobs.code_patterns (helpers, scan), worker.jobs.code_scope, core.confidence.
Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.confidence import WEAK, assess
from core.findings import Severity
from worker.jobs import code_patterns as cp
from worker.jobs import code_scope
from worker.jobs.code_patterns import tools
from worker.jobs.code_patterns.helpers import helper_place
from worker.jobs.code_patterns.tools import Hit, RunOut

FILES = {
    "package.json": {"name": "shop", "bin": "cli.js"},
    "apps/web/package.json": {"name": "@shop/web", "dependencies": {"next": "15"}},
    "apps/web/scripts/release.js": "run()",
    "apps/web/public/scripts/app.js": "run()",
    "apps/web/src/scripts/menu.js": "run()",
    "packages/store-cli/package.json": {"name": "@shop/store-cli"},
    "packages/store-cli/src/utils/run.ts": "run()",
    "packages/seed/package.json": {"name": "@shop/seed", "bin": {"seed": "dist/seed.js"}},
    "packages/seed/src/seed.ts": "run()",
    "packages/api/package.json": {
        "name": "@shop/api",
        "bin": "dist/server.js",
        "dependencies": {"express": "5"},
    },
    "packages/api/src/server.ts": "run()",
    "widget/package.json": {"name": "widget"},
    "widget/compiler/sizes.js": "import { parseArgs } from 'node:util'\nparseArgs({})\n",
    "widget/compiler/minify.js": "export function minify(text) { return text }\n",
    "widget/src/track.js": "send(process.argv)",
    "backend/pyproject.toml": "[project]\nname = 'backend'\n",
    "backend/scripts/load.py": "run()",
    "scripts/bump.js": "run()",
    "src/index.js": "run()",
}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    for rel, body in FILES.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        text = body if isinstance(body, str) else json.dumps(body)
        (root / rel).write_text(text, encoding="utf-8")
    return root


def test_helper_code_inside_the_repo_is_found_and_look_alikes_are_not(repo: Path) -> None:
    assert helper_place(repo, "apps/web/scripts/release.js") == ("apps/web/scripts", "scripts")
    assert helper_place(repo, "backend/scripts/load.py") == ("backend/scripts", "scripts")
    assert helper_place(repo, "packages/store-cli/src/utils/run.ts") == (
        "packages/store-cli",
        "cli",
    )
    assert helper_place(repo, "packages/seed/src/seed.ts") == ("packages/seed", "cli")
    assert helper_place(repo, "widget/compiler/sizes.js") == ("widget/compiler", "build")
    # Scripts the browser loads: no package starts in public/ or src/.
    assert helper_place(repo, "apps/web/public/scripts/app.js") is None
    assert helper_place(repo, "apps/web/src/scripts/menu.js") is None
    # It has a `bin`, but it is a web server.
    assert helper_place(repo, "packages/api/src/server.ts") is None
    # In a build folder, but nothing says it is started from the command line; and the reverse.
    assert helper_place(repo, "widget/compiler/minify.js") is None
    assert helper_place(repo, "widget/src/track.js") is None
    # The root package's own `bin` says nothing about one file; root folders are core's to name.
    assert helper_place(repo, "src/index.js") is None
    assert helper_place(repo, "scripts/bump.js") is None
    assert helper_place(repo, "gone/scripts/x.js") is None


def test_a_broken_or_odd_package_file_is_not_a_command_line_tool(repo: Path) -> None:
    (repo / "packages/seed/package.json").write_text("{ not json", encoding="utf-8")
    assert helper_place(repo, "packages/seed/src/seed.ts") is None
    (repo / "packages/seed/package.json").write_text('["bin"]', encoding="utf-8")
    assert helper_place(repo, "packages/seed/src/seed.ts") is None


def test_the_scan_marks_them_and_they_are_one_step_lower_and_weak(
    repo: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hits = [
        Hit("eslint", "sf/shell-command", "apps/web/scripts/release.js", 1),
        Hit("eslint", "sf/shell-command", "packages/store-cli/src/utils/run.ts", 1),
        Hit("eslint", "sf/shell-command", "widget/compiler/sizes.js", 2),
        Hit("eslint", "sf/shell-command", "packages/api/src/server.ts", 1),
    ]
    monkeypatch.setattr(cp, "run_eslint", lambda *a: RunOut(hits=list(hits)))
    monkeypatch.setattr(tools.shutil, "which", lambda name: None)
    found = cp.scan(repo, "me/shop", "abc123", [], [], tmp_path).findings
    rated = {f.evidence["file"]: f for f in code_scope.by_place(found, [])}
    assert len(rated) == 4
    wanted = {
        "apps/web/scripts/release.js": ("apps/web/scripts/, a folder of helper scripts", "script"),
        "packages/store-cli/src/utils/run.ts": (
            "packages/store-cli/, a command-line tool",
            "part of a command-line tool",
        ),
        "widget/compiler/sizes.js": ("widget/compiler/, a folder of build scripts", "a build"),
    }
    for file, (note, reason) in wanted.items():
        f = rated[file]
        assert f.severity == Severity.info and note in (f.summary or ""), file
        assert "couldn't tell whether it runs in production" in (f.summary or "")
        got = assess(f.check_id, f.severity, f.evidence)
        assert got.level == WEAK and reason in got.reason and file in got.reason
    served = rated["packages/api/src/server.ts"]
    assert served.severity == Severity.medium and "helper_folder" not in served.evidence
    assert assess(served.check_id, served.severity, served.evidence).level > WEAK
