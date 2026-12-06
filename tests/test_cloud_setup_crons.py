"""Tests for the scheduled jobs read from vercel.json: routes found for a Next.js app router, a
pages router and plain Vercel functions (also in an app folder); each state (checked, open,
unknown); the x-vercel-cron header alone is not a secret; a middleware or an auth helper we can't
follow means unknown, never open; a local import is followed one hop; a symlink, a file outside
the repo and an over-size file are not read; and one finding per vercel.json with a place per open
route.

Uses: worker.jobs.cloud_setup, worker.jobs.cloud_setup.crons, core.codes. Used by: pytest.
"""

import json
import os
from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Severity
from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import crons
from worker.jobs.repo_scan import MAX_FILE_BYTES

REPO, SHA = "me/shop", "abc123def4567890"
CHECKS = (
    "export function GET(req: Request) {\n"
    "  if (req.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`)\n"
    "    return new Response('no', { status: 401 })\n"
    "  return Response.json({ ok: true })\n"
    "}\n"
)
OPEN = "export function GET() {\n  return Response.json({ ok: true })\n}\n"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _vercel(root: Path, paths: list[str], at: str = "vercel.json") -> None:
    doc = {"crons": [{"path": p, "schedule": "0 5 * * *"} for p in paths]}
    _write(root, at, json.dumps(doc, indent=2))


def _states(root: Path, at: str = "vercel.json") -> dict[str, tuple[str | None, str]]:
    scan = cloud_setup.scan(root, REPO, SHA, [], [], [], root)
    row = next(h for h in scan.data["hosting"] if h["file"] == at)
    return {c["path"]: (c["file"], c["state"]) for c in row["crons"]}


@pytest.mark.parametrize(
    ("rel", "path"),
    [
        ("app/api/cron/x/route.ts", "/api/cron/x"),
        ("src/app/api/cron/x/route.mjs", "/api/cron/x"),
        ("pages/api/cron/x.js", "/api/cron/x"),
        ("pages/api/cron/x/index.tsx", "/api/cron/x"),
        ("src/pages/api/cron/x.ts", "/api/cron/x?token=1"),
        ("api/cron/x.py", "/api/cron/x"),
        ("api/cron/x.go", "/api/cron/x"),
    ],
)
def test_route_found_in_each_layout(tmp_path: Path, rel: str, path: str) -> None:
    _vercel(tmp_path, [path])
    _write(tmp_path, rel, CHECKS)
    assert _states(tmp_path) == {path: (rel, "checked")}


def test_routes_are_found_next_to_the_vercel_json(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/a"], "apps/web/vercel.json")
    _write(tmp_path, "apps/web/app/api/a/route.ts", OPEN)
    _write(tmp_path, "app/api/a/route.ts", CHECKS)  # the repo top is not this app
    assert _states(tmp_path, "apps/web/vercel.json") == {
        "/api/a": ("apps/web/app/api/a/route.ts", "open")
    }


def test_the_three_states(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/ok", "/api/open", "/api/gone", "/api/helper"])
    _write(tmp_path, "app/api/ok/route.ts", CHECKS)
    _write(tmp_path, "app/api/open/route.ts", OPEN)
    helper = "import { getSession } from 'some-lib'\nexport const GET = () => getSession()\n"
    _write(tmp_path, "app/api/helper/route.ts", helper)
    assert _states(tmp_path) == {
        "/api/ok": ("app/api/ok/route.ts", "checked"),
        "/api/open": ("app/api/open/route.ts", "open"),
        "/api/gone": (None, "unknown"),
        "/api/helper": ("app/api/helper/route.ts", "unknown"),
    }


def test_x_vercel_cron_alone_is_not_a_secret(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/c"])
    text = (
        "export function GET(req: Request) {\n  if (!req.headers.get('x-vercel-cron')) return\n}\n"
    )
    _write(tmp_path, "app/api/c/route.ts", text)
    assert _states(tmp_path) == {"/api/c": ("app/api/c/route.ts", "open")}


def test_a_signature_verifier_counts(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/c"])
    _write(tmp_path, "app/api/c/route.ts", "if (!crypto.timingSafeEqual(a, b)) throw 1\n")
    assert _states(tmp_path)["/api/c"][1] == "checked"


def test_a_python_function_reading_an_environment_secret(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/py"])
    text = (
        "import os\n"
        "class handler(BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        sent = self.headers.get('authorization')\n"
        "        ok = sent == 'Bearer ' + os.environ['CRON_SECRET']\n"
    )
    _write(tmp_path, "api/py.py", text)
    assert _states(tmp_path)["/api/py"] == ("api/py.py", "checked")


@pytest.mark.parametrize(
    "middleware",
    [
        "export const config = { matcher: ['/api/:path*'] }\n",
        "export const config = { matcher: ['/dashboard'] }\n// guards /api/cron\n",
        "export function middleware() {}\n",  # no matcher: runs on every path
    ],
)
def test_a_middleware_next_to_the_app_means_unknown(tmp_path: Path, middleware: str) -> None:
    _vercel(tmp_path, ["/api/cron/x"])
    _write(tmp_path, "app/api/cron/x/route.ts", OPEN)
    _write(tmp_path, "middleware.ts", middleware)
    assert _states(tmp_path)["/api/cron/x"][1] == "unknown"


def test_a_middleware_for_other_paths_changes_nothing(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/cron/x"])
    _write(tmp_path, "app/api/cron/x/route.ts", OPEN)
    _write(tmp_path, "src/middleware.ts", "export const config = { matcher: ['/admin/:p*'] }\n")
    assert _states(tmp_path)["/api/cron/x"][1] == "open"


def test_a_checked_route_stays_checked_under_a_middleware(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/c"])
    _write(tmp_path, "app/api/c/route.ts", CHECKS)
    _write(tmp_path, "middleware.ts", "export function middleware() {}\n")
    assert _states(tmp_path)["/api/c"][1] == "checked"


def test_a_local_import_is_followed_one_hop(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/a", "/api/b", "/api/deep"])
    guard = (
        "export const ok = (req: Request) =>\n  req.headers.get('x') === process.env.CRON_SECRET\n"
    )
    _write(tmp_path, "lib/cron.ts", guard)
    _write(tmp_path, "app/api/a/route.ts", "import { ok } from '@/lib/cron'\nGET = () => ok()\n")
    _write(tmp_path, "app/api/b/route.ts", "import { ok } from '../../../lib/cron'\n")
    # Two hops away: the route imports a file that imports the check. Not followed.
    _write(tmp_path, "lib/mid.ts", "import { ok } from './cron'\nexport const m = ok\n")
    _write(tmp_path, "app/api/deep/route.ts", "import { m } from '@/lib/mid'\nGET = () => m()\n")
    got = _states(tmp_path)
    assert got["/api/a"][1] == "checked" and got["/api/b"][1] == "checked"
    assert got["/api/deep"][1] == "open"


def test_src_alias_and_index_files(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/a"])
    _write(tmp_path, "src/lib/auth/index.ts", "const k = process.env.CRON_SECRET; headers.get(k)\n")
    _write(tmp_path, "app/api/a/route.ts", "import x from '@/lib/auth'\n")
    assert _states(tmp_path)["/api/a"][1] == "checked"


def test_symlinks_and_oversize_files_are_not_read(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/link", "/api/big", "/api/dirlink"])
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "route.ts").write_text(CHECKS, encoding="utf-8")
    (tmp_path / "app/api/link").mkdir(parents=True)
    (tmp_path / "app/api/dirlink").mkdir(parents=True)
    try:
        os.symlink(outside / "route.ts", tmp_path / "app/api/link/route.ts")
        os.symlink(outside, tmp_path / "app/api/dirlink/real", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not allowed here")
    _write(tmp_path, "app/api/big/route.ts", OPEN + "// " + "x" * MAX_FILE_BYTES)
    got = _states(tmp_path)
    assert got["/api/link"] == (None, "unknown")
    assert got["/api/big"] == (None, "unknown")
    assert crons.classify(tmp_path, ".", "/api/../../etc/passwd") == (None, "unknown")


def test_a_symlinked_import_is_not_followed(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/a"])
    outside = tmp_path.parent / f"{tmp_path.name}-lib"
    outside.mkdir()
    (outside / "cron.ts").write_text("headers.get(1); process.env.CRON_SECRET\n", encoding="utf-8")
    (tmp_path / "lib").mkdir()
    try:
        os.symlink(outside / "cron.ts", tmp_path / "lib/cron.ts")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not allowed here")
    _write(tmp_path, "app/api/a/route.ts", "import { x } from '@/lib/cron'\n")
    assert _states(tmp_path)["/api/a"][1] == "open"


def test_one_finding_per_file_with_a_place_per_open_route(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/ok", "/api/one", "/api/two"])
    _write(tmp_path, "app/api/ok/route.ts", CHECKS)
    _write(tmp_path, "app/api/one/route.ts", OPEN)
    _write(tmp_path, "app/api/two/route.ts", OPEN)
    scan = cloud_setup.scan(tmp_path, REPO, SHA, [], [], [], tmp_path)
    (found,) = scan.findings
    assert found.check_id == "code.hosting.cron_open" and found.severity == Severity.medium
    assert resolve(found.check_id, "code").code == "SF-CLD-805"
    assert found.evidence["found"] == ["/api/one", "/api/two"]
    assert found.evidence["lines"] == [8, 12] and found.evidence["line"] == 8
    assert scan.data["hosting"][0]["found"] == 1


def test_no_finding_when_nothing_is_open(tmp_path: Path) -> None:
    _vercel(tmp_path, ["/api/ok", "/api/gone"])
    _write(tmp_path, "app/api/ok/route.ts", CHECKS)
    assert cloud_setup.scan(tmp_path, REPO, SHA, [], [], [], tmp_path).findings == []


def test_crons_are_capped_and_bad_entries_skipped(tmp_path: Path) -> None:
    paths = [f"/api/c{n}" for n in range(60)]
    doc = {"crons": [*({"path": p} for p in paths), "junk", {"schedule": "* * * * *"}]}
    text = json.dumps(doc)
    got = crons.read_crons(doc, text)
    assert len(got) == crons.MAX_CRONS and got[0] == {"path": "/api/c0", "schedule": "", "line": 1}
    assert crons.read_crons({"crons": "no"}, "") == []
