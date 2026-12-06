"""A scheduled route whose file only passes on a handler from another module is judged by the
file that holds the handler: found through a relative path, a tsconfig path, baseUrl, or a
package of the same repo (by the name in its package.json, its exports map included). The twins:
the handler's file has no secret check (still reported as open), and a handler in a file we
can't read is unknown, never open. Sample shapes written here.

Uses: worker.jobs.cloud_setup (crons, js_imports). Used by: `pytest`.
"""

import json
from pathlib import Path

import pytest

from core.findings import Severity
from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import js_imports

REPO, SHA = "me/shop", "a" * 40
CHECKS = (
    "import { NextResponse } from 'next/server';\n"
    "export async function GET(request: Request) {\n"
    "  const sent = request.headers.get('authorization');\n"
    "  if (sent !== `Bearer ${process.env.CRON_SECRET}`) {\n"
    "    return new Response('Unauthorized', { status: 401 });\n"
    "  }\n"
    "  return NextResponse.json({ ok: true });\n"
    "}\n"
)
OPEN = "export async function GET() {\n  return Response.json({ ok: true });\n}\n"
ROUTE = (
    'import { respond } from "app/api/respond";\n'
    "\n"
    'import { GET as handler } from "@acme/jobs/tasks/cron";\n'
    "\n"
    "export const GET = respond(handler);\n"
    "\n"
    "/**\n * Runs each minute: fresh data each time, see https://example.com/caching\n **/\n"
    "export const revalidate = 0;\n"
)
TSCONFIG = (
    '{\n  "extends": "@acme/tsconfig/nextjs.json",\n  "compilerOptions": {\n'
    '    "baseUrl": ".",\n    "paths": {\n      "~/*": ["modules/*"],\n'
    '      "@jobs/*": ["../../packages/jobs/*"],\n    },\n  },\n'
    '  "include": [\n    /* app files */\n    "**/*.ts", // every one\n  ],\n}\n'
)
WEB = "apps/web"
PATH = "/api/tasks/cron"
AT = f"{WEB}/app/api/tasks/cron/route.ts"


def _write(root: Path, files: dict[str, str]) -> None:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")


def _monorepo(root: Path, route: str, handler: str | None, **more: str) -> None:
    vercel = {"crons": [{"path": PATH, "schedule": "* * * * *"}]}
    files = {
        "package.json": json.dumps({"name": "shop", "workspaces": ["apps/*", "packages/*"]}),
        f"{WEB}/vercel.json": json.dumps(vercel, indent=2),
        f"{WEB}/tsconfig.json": TSCONFIG,
        f"{WEB}/app/api/respond.ts": "export const respond = (h: any) => h;\n",
        "packages/jobs/package.json": json.dumps({"name": "@acme/jobs", "main": "index.ts"}),
        AT: route,
        **more,
    }
    if handler is not None:
        files["packages/jobs/tasks/cron.ts"] = handler
    _write(root, files)


def _state(root: Path) -> tuple[str, list[str]]:
    scan = cloud_setup.scan(root, REPO, SHA, [], [], [], root)
    (row,) = scan.data["hosting"]
    (cron,) = row["crons"]
    assert cron["file"] == AT
    return cron["state"], [f.check_id for f in scan.findings]


def test_a_handler_in_a_package_of_the_same_repo_is_read(tmp_path: Path) -> None:
    _monorepo(tmp_path, ROUTE, CHECKS)
    assert _state(tmp_path) == ("checked", [])


def test_the_same_route_with_no_check_in_the_handler_is_still_open(tmp_path: Path) -> None:
    """The dangerous twin."""
    _monorepo(tmp_path, ROUTE, OPEN)
    state, found = _state(tmp_path)
    assert state == "open" and found == ["code.hosting.cron_open"]
    scan = cloud_setup.scan(tmp_path, REPO, SHA, [], [], [], tmp_path)
    assert scan.findings[0].severity == Severity.medium
    assert scan.findings[0].evidence["found"] == [PATH]


def test_a_handler_we_cannot_read_is_unknown_not_open(tmp_path: Path) -> None:
    _monorepo(tmp_path, ROUTE, None)  # the package is there, the file is not
    assert _state(tmp_path) == ("unknown", [])


def test_a_handler_from_a_package_outside_the_repo_is_unknown(tmp_path: Path) -> None:
    _monorepo(tmp_path, ROUTE.replace("@acme/jobs", "@other/jobs"), CHECKS)
    assert _state(tmp_path) == ("unknown", [])


@pytest.mark.parametrize(
    "route",
    [
        'export { GET } from "../../../../../../packages/jobs/tasks/cron";\n',
        'export * from "@jobs/tasks/cron";\n',  # a tsconfig path
        'import handler from "@acme/jobs/tasks/cron";\nexport default handler;\n',
        'const { GET } = require("@acme/jobs/tasks/cron");\nmodule.exports = { GET };\n',
        'import { GET } from "@acme/jobs/tasks/cron.js";\nexport { GET };\n',
    ],
)
def test_each_way_of_passing_a_handler_on(tmp_path: Path, route: str) -> None:
    _monorepo(tmp_path, route, CHECKS)
    assert _state(tmp_path) == ("checked", [])
    (tmp_path / "packages/jobs/tasks/cron.ts").write_text(OPEN, encoding="utf-8")
    assert _state(tmp_path)[0] == "open"  # the twin


def test_the_packages_exports_map_is_followed(tmp_path: Path) -> None:
    manifest = {"name": "@acme/jobs", "exports": {"./tasks/*": {"default": "./src/*-handler.ts"}}}
    more = {"packages/jobs/src/cron-handler.ts": CHECKS}
    _monorepo(tmp_path, ROUTE, None, **more)
    (tmp_path / "packages/jobs/package.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert _state(tmp_path) == ("checked", [])


def test_the_handlers_own_import_is_followed_one_hop(tmp_path: Path) -> None:
    handler = 'import { ok } from "./guard";\nexport const GET = (r: Request) => ok(r) && run();\n'
    guard = "export const ok = (r: Request) => r.headers.get('x') === process.env.CRON_SECRET;\n"
    _monorepo(tmp_path, ROUTE, handler, **{"packages/jobs/tasks/guard.ts": guard})
    assert _state(tmp_path) == ("checked", [])


def test_a_handler_that_calls_an_auth_helper_is_unknown(tmp_path: Path) -> None:
    handler = 'import { requireSession } from "somewhere";\n' + OPEN.replace(
        "return", "await requireSession();\n  return"
    )
    _monorepo(tmp_path, ROUTE, handler)
    assert _state(tmp_path) == ("unknown", [])


def test_a_route_with_code_of_its_own_is_judged_as_before(tmp_path: Path) -> None:
    """Passing on is only read for a file with no function of its own."""
    own = 'import { log } from "@other/log";\n' + OPEN
    _monorepo(tmp_path, own, CHECKS)
    assert _state(tmp_path)[0] == "open"


def test_what_a_route_passes_on() -> None:
    assert js_imports.handler_specs(ROUTE) == ["@acme/jobs/tasks/cron"]
    assert js_imports.handler_specs('export { GET, POST } from "./x";\n') == ["./x"]
    assert js_imports.handler_specs("export const dynamic = 'force-dynamic';\n") == []
    assert js_imports.handler_specs(OPEN) == []
    wrapped = 'import { a } from "./a";\nimport { w } from "w";\nexport const GET = w(a);\n'
    assert js_imports.handler_specs(wrapped) == ["./a"]  # the wrapper is called, not passed on


def test_a_tsconfig_with_comments_and_trailing_commas_is_read() -> None:
    options = js_imports.loose_json(TSCONFIG)["compilerOptions"]
    assert options["paths"]["@jobs/*"] == ["../../packages/jobs/*"]
    assert js_imports.loose_json("not json") == {} and js_imports.loose_json("[1]") == {}


def test_nothing_outside_the_repo_is_read(tmp_path: Path) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / "cron.ts").write_text(CHECKS, encoding="utf-8")
    route = f'export {{ GET }} from "../../../../../../../{outside.name}/cron";\n'
    _monorepo(tmp_path, route, None)
    assert _state(tmp_path) == ("unknown", [])
