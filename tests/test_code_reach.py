"""Does the repo's own code import a package with a known hole (worker.jobs.code_reach): a fake
repo written into a temporary folder (JavaScript, Python, Rust, Go, with installed packages,
build output and a bundled file that must not count), the answer per package, and the rating
rule on the dependency findings made from tests/fixtures/code_scan/osv.json.

Uses: worker.jobs (code_reach, code_deps), core.repo_scope. Used by: `pytest`.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from core.findings import FindingIn, Severity
from core.repo_scope import DEFAULT_REPO_EXCLUDE, parse_repo_patterns
from worker.jobs import code_deps, code_reach
from worker.jobs.code_reach import Reach

FIX = Path(__file__).parent / "fixtures" / "code_scan"
REPO = "me/shop"
EXCLUDE = parse_repo_patterns(DEFAULT_REPO_EXCLUDE)

APP_TSX = """\
import React, { useState } from 'react'
import { Button } from "@scope/ui/button"
import get from 'lodash/get'
import type { Thing } from 'types-only'
import {
  a,
  b,
} from 'multi-line'
import './local'
import helper from '@/lib/helper'
import fs from 'node:fs'
import 'side-effect/register'
export * from 're-exported'
const lazy = await import('dyn-lib')
const old = require("req-lib")
const where = require.resolve('resolved-lib/package.json')
"""

FILES: dict[str, str] = {
    "package.json": json.dumps(
        {
            "dependencies": {
                "react": "19",
                "next": "15",
                "lodash": "4",
                "left-pad": "1",
                "typescript": "5",
                "tailwindcss": "4",
                "pg": "8",
                "some-peer": "1",
            },
            "devDependencies": {"eslint": "9", "eslint-config-next": "15"},
            "scripts": {"build": "next build && tsc --noEmit", "lint": "eslint ."},
        }
    ),
    "package-lock.json": json.dumps(
        {
            "packages": {
                "": {"name": "shop"},
                "node_modules/next": {
                    "version": "15.0.0",
                    "peerDependencies": {"react": "*", "some-peer": "*"},
                },
                "node_modules/eslint-plugin-foo": {
                    "version": "1.0.0",
                    "peerDependencies": {"lint-core": "*"},
                },
            }
        }
    ),
    "src/app.tsx": APP_TSX,
    "src/other.ts": 'import _ from "lodash"\nimport Link from "next/link"\n',
    "src/styles.css": '@import "tailwind-like";\n@plugin "@scope/css-plugin";\n',
    "src/Widget.vue": '<script setup>\nimport { ref } from "vue"\n</script>\n',
    "postcss.config.mjs": "export default { plugins: { tailwindcss: {}, autoprefixer: {} } }\n",
    ".eslintrc.json": json.dumps({"extends": ["next/core-web-vitals"], "plugins": ["foo"]}),
    "next.config.ts": "import withPlugin from 'build-plugin'\nexport default withPlugin({})\n",
    # None of these are the repo's own code.
    "node_modules/x/index.js": "require('left-pad')\n",
    "dist/bundle.js": "require('left-pad')\n",
    "src/vendor.min.js": "require('left-pad')\n",
    "src/bundled.js": "require('left-pad');" + "x=1;" * 2000,
    "src/app.test.ts": "import pad from 'left-pad'\n",
    "api/main.py": (
        "import os, requests\n"
        "import yaml\n"
        "from bs4 import BeautifulSoup\n"
        "from PIL import Image\n"
        "import google.cloud.storage as gcs\n"
        "from . import local\n"
        "import importlib\n"
        'mod = importlib.import_module("simplejson")\n'
    ),
    "src-tauri/Cargo.toml": (
        '[dependencies]\nserde = "1"\nserde_json = "1"\ntauri-plugin-x = "2"\n'
        'renamed = { package = "real-name", version = "1" }\n'
    ),
    "src-tauri/src/main.rs": (
        "use serde::Serialize;\nextern crate libc;\n"
        "fn main() { let _ = serde_json::to_string(&1); renamed::go(); }\n"
    ),
    "svc/main.go": (
        'package main\n\nimport (\n\t"fmt"\n\t"github.com/gin-gonic/gin"\n'
        '\tjwt "github.com/golang-jwt/jwt/v5"\n)\n\nimport "golang.org/x/net/html"\n'
    ),
}


@pytest.fixture(scope="module")
def reach(tmp_path_factory: pytest.TempPathFactory) -> Reach:
    root = tmp_path_factory.mktemp("repo")
    for rel, text in FILES.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    found, status = code_reach.scan(root, [], EXCLUDE)
    assert found is not None and status == "ran: 7 source files read"
    return found


def _use(reach: Reach, eco: str, name: str) -> str:
    return str(reach.use_of(eco, name)["code_use"])


def test_imports_of_every_shape_count(reach: Reach) -> None:
    for name in (
        "react",
        "@scope/ui",  # a subpath of a scoped package
        "lodash",  # a subpath, and the bare name in another file
        "types-only",
        "multi-line",
        "side-effect",
        "re-exported",
        "dyn-lib",  # import()
        "req-lib",  # require()
        "resolved-lib",
        "tailwind-like",  # from a stylesheet
        "@scope/css-plugin",
        "vue",  # inside a single-file component
    ):
        assert _use(reach, "npm", name) == "imported", name
    lodash = reach.use_of("npm", "lodash")
    assert lodash["imported_files"] == 2
    assert lodash["imported_in"] == ["src/app.tsx", "src/other.ts"]
    assert reach.use_of("npm", "React")["code_use"] == "imported"  # names compare lower case


def test_paths_aliases_and_built_ins_are_not_packages(reach: Reach) -> None:
    assert code_reach.npm_package("./local") is None
    assert code_reach.npm_package("@/lib/helper") is None
    assert code_reach.npm_package("node:fs") is None
    assert code_reach.npm_package("@scope/ui/button") == "@scope/ui"
    assert code_reach.npm_package("lodash/get") == "lodash"
    assert "@" not in reach.seen["js"] and "node:fs" not in reach.seen["js"]


def test_not_imported_and_what_does_not_count_as_your_code(reach: Reach) -> None:
    # left-pad is named in node_modules, build output, a bundled file, a .min.js and a test.
    assert reach.use_of("npm", "left-pad") == {"code_use": "none"}
    assert _use(reach, "npm", "never-heard-of") == "none"


def test_used_by_the_build_is_not_imported_by_the_code(reach: Reach) -> None:
    assert reach.use_of("npm", "typescript") == {
        "code_use": "build",
        "build_use": "package.json scripts",  # tsc is typescript's command
    }
    assert reach.use_of("npm", "eslint")["build_use"] == "package.json scripts"
    assert reach.use_of("npm", "tailwindcss")["build_use"] == "postcss.config.mjs"
    assert reach.use_of("npm", "autoprefixer")["code_use"] == "build"
    assert reach.use_of("npm", "build-plugin")["build_use"] == "next.config.ts"
    # Short names a tool accepts: "next/core-web-vitals", plugins: ["foo"].
    assert _use(reach, "npm", "eslint-config-next") == "build"
    assert _use(reach, "npm", "eslint-plugin-foo") == "build"
    assert reach.use_of("npm", "@types/node") == {
        "code_use": "build",
        "build_use": "type definitions",
    }
    # Needed by a package only the build uses.
    assert reach.use_of("npm", "lint-core")["needed_by"] == ["eslint-plugin-foo"]
    # next is in a script and a config file, and the code imports it: imported wins.
    assert _use(reach, "npm", "next") == "imported"


def test_couldnt_tell_for_packages_loaded_by_name(reach: Reach) -> None:
    pg = reach.use_of("npm", "pg")
    assert pg["code_use"] == "unknown" and "loaded by name" in pg["code_use_why"]
    # A package nothing imports that one the code does import asks for.
    peer = reach.use_of("npm", "some-peer")
    assert peer["code_use"] == "unknown" and peer["needed_by"] == ["next"]
    # Expo and React Native packages are built into the mobile app with no import.
    for name in ("expo-camera", "react-native-screens", "@expo/metro-runtime"):
        assert _use(reach, "npm", name) == "unknown", name
    assert _use(reach, "npm", "expose-loader") == "none"


def test_python_names_that_differ_from_the_package(reach: Reach) -> None:
    for dist in ("PyYAML", "beautifulsoup4", "Pillow", "requests", "google-cloud-storage"):
        assert _use(reach, "PyPI", dist) == "imported", dist
    assert _use(reach, "PyPI", "simplejson") == "imported"  # import_module("simplejson")
    assert reach.use_of("PyPI", "pyyaml")["imported_in"] == ["api/main.py"]
    # Known to be imported under its own name, and no file does.
    assert reach.use_of("PyPI", "urllib3") == {"code_use": "none"}
    assert reach.use_of("PyPI", "python-dateutil") == {"code_use": "none"}  # dateutil
    # Not in the table: the module name isn't known, so never "not imported".
    odd = reach.use_of("PyPI", "some-odd-dist")
    assert odd["code_use"] == "unknown" and "isn't known" in odd["code_use_why"]
    assert _use(reach, "PyPI", "gunicorn") == "unknown"  # started from a command line
    assert _use(reach, "PyPI", "psycopg2-binary") == "unknown"  # named in a connection string


def test_rust_and_go(reach: Reach) -> None:
    assert _use(reach, "crates.io", "serde") == "imported"
    assert _use(reach, "crates.io", "serde_json") == "imported"  # a path, with no `use`
    assert _use(reach, "crates.io", "libc") == "imported"  # extern crate
    assert _use(reach, "crates.io", "real-name") == "imported"  # renamed in Cargo.toml
    assert _use(reach, "crates.io", "tauri-plugin-x") == "unknown"  # listed, never named
    assert _use(reach, "crates.io", "deep-crate") == "none"
    assert _use(reach, "Go", "github.com/gin-gonic/gin") == "imported"
    assert _use(reach, "Go", "github.com/golang-jwt/jwt/v5") == "imported"
    assert _use(reach, "Go", "golang.org/x/net") == "imported"  # a package inside the module
    assert _use(reach, "Go", "github.com/unused/mod") == "none"
    assert _use(reach, "Go", "stdlib") == "unknown"


def test_couldnt_tell_without_source_or_for_other_ecosystems(tmp_path: Path) -> None:
    assert _use(Reach(), "npm", "lodash") == "unknown"
    assert _use(Reach(), "PyPI", "urllib3") == "unknown"
    assert _use(Reach(), "Maven", "org.x:y") == "unknown"
    (tmp_path / "package-lock.json").write_text("{}")
    found, status = code_reach.scan(tmp_path, [], EXCLUDE)
    assert found is not None and status == "ran: 0 source files read"
    why = found.use_of("npm", "lodash")["code_use_why"]
    assert why == "no JavaScript or TypeScript files were read"


def test_file_cap_never_says_not_imported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("a.js", "b.js", "c.js"):
        (tmp_path / name).write_text(f"import x from '{name[0]}-lib'\n")
    monkeypatch.setattr(code_reach, "MAX_FILES", 2)
    found, status = code_reach.scan(tmp_path, [], [])
    assert found is not None and found.capped and status.endswith("stopped at 2 files")
    assert _use(found, "npm", "a-lib") == "imported"
    assert _use(found, "npm", "c-lib") == "unknown"


def test_repo_scope_applies(tmp_path: Path) -> None:
    (tmp_path / "old").mkdir()
    (tmp_path / "old" / "a.js").write_text("import x from 'old-lib'\n")
    (tmp_path / "b.js").write_text("import y from 'new-lib'\n")
    found, _ = code_reach.scan(tmp_path, [], ["old"])
    assert found is not None
    assert (_use(found, "npm", "old-lib"), _use(found, "npm", "new-lib")) == ("none", "imported")


# --- the rating ------------------------------------------------------------------------------


def _hole(name: str, severity: Severity = Severity.critical, **ev: Any) -> FindingIn:
    eco = ev.pop("ecosystem", "npm")
    return FindingIn(
        check_id=ev.pop("check_id", "code.dependency"),
        category="code",  # type: ignore[arg-type]
        severity=severity,
        title=f"{name} 1.0.0 has 1 known security hole",
        location=f"{REPO}/package-lock.json#{eco}:{name}",
        summary="bad.",
        evidence={"package": name, "version": "1.0.0", "ecosystem": eco, **ev},
    )


def _ranked(reach: Reach, f: FindingIn) -> FindingIn:
    (out,) = code_reach.rank([f], reach)
    return out


def test_a_hole_in_a_package_nothing_imports_is_medium_at_most(reach: Reach) -> None:
    out = _ranked(reach, _hole("left-pad"))
    assert out.severity == Severity.medium
    assert out.evidence and out.evidence["code_use"] == "none"
    assert out.evidence["capped"] == code_reach.CAPPED
    assert out.summary == "bad. Installed, but nothing in your code imports it."
    # Same for one only the build uses.
    build = _ranked(reach, _hole("typescript"))
    assert build.severity == Severity.medium and build.evidence
    assert build.evidence["build_use"] == "package.json scripts"
    assert build.summary == "bad. Your code doesn't import it: only the build uses it."
    # Not one a package.json lists, and not known to be indirect: plain words.
    assert _ranked(reach, _hole("urllib3", ecosystem="PyPI")).summary == (
        "bad. Nothing in your code imports it."
    )


def test_imported_and_couldnt_tell_change_nothing(reach: Reach) -> None:
    used = _ranked(reach, _hole("lodash"))
    assert used.severity == Severity.critical and used.evidence
    assert "capped" not in used.evidence and used.evidence["imported_files"] == 2
    assert used.summary == "bad. Your code imports this in 2 files."
    assert _ranked(reach, _hole("react")).summary == "bad. Your code imports this in 1 file."
    unsure = _ranked(reach, _hole("pg"))
    assert unsure.severity == Severity.critical and unsure.summary == "bad."
    assert unsure.evidence and unsure.evidence["code_use"] == "unknown"
    peer = _ranked(reach, _hole("some-peer"))
    assert peer.severity == Severity.critical
    assert peer.summary == "bad. Your code doesn't import it, but next needs it."
    # No pass over the source: the findings are handed back untouched.
    assert code_reach.rank([_hole("left-pad")], None) == [_hole("left-pad")]


def test_known_exploited_likely_attacked_and_live_keep_their_rating(reach: Reach) -> None:
    hole = _hole("left-pad")
    kev = _hole("left-pad", check_id="code.exploited")
    dep, exploited = code_reach.rank([hole, kev], reach)
    assert dep.severity == exploited.severity == Severity.critical
    assert exploited.evidence and exploited.evidence["code_use"] == "none"
    assert "capped" not in exploited.evidence and "capped" not in (dep.evidence or {})
    assert "nothing in your code imports it" in (exploited.summary or "")
    assert _ranked(reach, _hole("left-pad", epss_percent=40.0)).severity == Severity.critical
    assert _ranked(reach, _hole("left-pad", epss_percent=0.4)).severity == Severity.medium
    assert _ranked(reach, _hole("left-pad", on_live_site=True)).severity == Severity.critical


def test_nothing_is_raised_or_lowered_past_medium(reach: Reach) -> None:
    for name in ("left-pad", "lodash", "pg", "typescript"):
        for sev in (Severity.medium, Severity.info):
            assert _ranked(reach, _hole(name, sev)).severity == sev
    # Already capped as indirect: the rating and its reason stay, the wording says how it is used.
    indirect = _hole("deep-lib", Severity.medium, indirect=True, capped="indirect dependency")
    out = _ranked(reach, indirect)
    assert out.severity == Severity.medium and out.evidence
    assert out.evidence["capped"] == "indirect dependency"
    assert out.summary == "bad. Only used through another package: nothing in your code imports it."


def test_the_finding_stays_the_same_row(reach: Reach) -> None:
    """Identity is the check and the place: neither changes, so the next scan updates the stored
    issue (lower, never "new" or "came back"). Other findings pass through untouched."""
    report = json.loads((FIX / "osv.json").read_text())
    (f,) = code_deps.osv_findings(report, REPO, "/repo")
    out = _ranked(reach, f)
    assert (out.check_id, out.location, out.title) == (f.check_id, f.location, f.title)
    assert out.fingerprint(1) == f.fingerprint(1)
    assert out.severity == f.severity == Severity.critical  # lodash is imported
    assert out.evidence and out.evidence["ids"] == (f.evidence or {})["ids"]
    other = FindingIn(
        check_id="code.malicious",
        category="code",  # type: ignore[arg-type]
        severity=Severity.critical,
        title="x",
        evidence={"package": "left-pad", "ecosystem": "npm"},
    )
    passed = FindingIn(
        check_id="code.exploited",
        category="code",  # type: ignore[arg-type]
        severity=Severity.ok,
        title="none",
    )
    assert code_reach.rank([other, passed], reach) == [other, passed]
