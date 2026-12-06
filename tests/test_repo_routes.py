"""Tests for API endpoints read from the repo: each framework's routes from file path and text
(Next.js route handlers and pages/api, Express, Fastify, NestJS, FastAPI, Flask, Django), what is
not a route, the walker's rules (repo scope, .secflashignore patterns, symlinks, big files, the
caps) and the Inventory list that joins them with the live site's endpoints.

Uses: core.repo_routes, worker.jobs.code_routes, app.services.inventory_lists. Used by: pytest.
"""

import contextlib
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.models import CheckResult
from app.services import inventory_lists
from core import repo_routes
from tests.threat_fakes import add_app
from worker.jobs import code_routes

EXPRESS = """
import express from 'express'
const app = express()
const router = express.Router()
app.get('/health', (req, res) => res.send('ok'))
router.post("/api/users/:id/avatar", upload)
router.all(`/api/hooks`, hook)
app.get('env')                      // a setting, not a route
app.get(`/api/${version}/x`, h)     // built at run time: not read
"""
NEST = """
@Controller('users')
export class UsersController {
  @Get() list() {}
  @Get(':id') one() {}
  @Post() add() {}
}
@Controller()
export class RootController {
  @Delete('sessions/:id') end() {}
}
"""
FASTAPI = """
from fastapi import APIRouter, FastAPI
app = FastAPI()
router = APIRouter(prefix="/api/items", tags=["items"])

@app.get("/health")
def health(): ...

@router.get("/{item_id}")
def one(item_id: int): ...

@router.post("")
def add(): ...

@router.get("/files/{rest:path}")
def files(rest: str): ...
"""
FLASK = """
from flask import Blueprint, Flask
app = Flask(__name__)
bp = Blueprint("admin", __name__, url_prefix="/admin")

@app.route("/")
def home(): ...

@bp.route("/users/<int:user_id>", methods=["GET", "DELETE"])
def user(user_id): ...
"""
DJANGO = """
from django.urls import include, path, re_path
urlpatterns = [
    path("", views.home),
    path("users/<int:pk>/", views.user),
    path("api/", include("api.urls")),
    re_path(r"^orders/(?P<order_id>[0-9]+)/$", views.order),
    re_path(r"^legacy/(\\d+)/x$", views.old),
]
"""


@pytest.mark.parametrize(
    ("rel", "text", "want"),
    [
        (
            "app/api/users/[id]/route.ts",
            "export async function GET(req) {}\nexport const DELETE = async () => {}\n",
            [("GET", "/api/users/{id}"), ("DELETE", "/api/users/{id}")],
        ),
        (
            "src/app/(shop)/api/cart/route.js",
            "async function POST() {}\nfunction update() {}\nexport { POST, update as PATCH }\n",
            [("POST", "/api/cart"), ("PATCH", "/api/cart")],
        ),
        (
            "app/api/files/[...path]/route.ts",
            "export const dynamic = 'x'",
            [("Any", "/api/files/{path}")],
        ),
        (
            "pages/api/orders/[id].ts",
            "export default function handler() {}",
            [("Any", "/api/orders/{id}")],
        ),
        ("pages/api/index.js", "", [("Any", "/api")]),
        (
            "server/routes.ts",
            EXPRESS,
            [("GET", "/health"), ("POST", "/api/users/{id}/avatar"), ("Any", "/api/hooks")],
        ),
        (
            "plugins/items.js",
            "export default async function (fastify) {\n  fastify.get('/items/:id', h)\n"
            "  fastify.route({ method: 'POST', url: '/items' })\n}\n",
            [("GET", "/items/{id}"), ("POST", "/items")],
        ),
        (
            "src/users.controller.ts",
            NEST,
            [
                ("GET", "/users"),
                ("GET", "/users/{id}"),
                ("POST", "/users"),
                ("DELETE", "/sessions/{id}"),
            ],
        ),
        (
            "api/main.py",
            FASTAPI,
            [
                ("GET", "/health"),
                ("GET", "/api/items/{item_id}"),
                ("POST", "/api/items"),
                ("GET", "/api/items/files/{rest}"),
            ],
        ),
        (
            "web/app.py",
            FLASK,
            [("GET", "/"), ("GET", "/admin/users/{user_id}"), ("DELETE", "/admin/users/{user_id}")],
        ),
        (
            "shop/urls.py",
            DJANGO,
            [("Any", "/"), ("Any", "/users/{pk}"), ("Any", "/orders/{order_id}")],
        ),
    ],
)
def test_routes_are_read_per_framework(rel: str, text: str, want: list[tuple[str, str]]) -> None:
    assert repo_routes.read(rel, text) == want


@pytest.mark.parametrize(
    ("rel", "text"),
    [
        # A client calling an API is not a server declaring one.
        ("web/src/api.ts", "import axios from 'axios'\nrouter.get('/users')\napp.get('/x')\n"),
        ("web/src/pages/Home.tsx", "export function GET() {}"),  # not a route handler file
        ("lib/client.py", "import requests\n@retry.get('/x')\ndef f(): ...\n"),
        ("docs/urls.txt", 'path("users/", view)'),
        ("app/page.tsx", "export default function Page() {}"),
    ],
)
def test_what_is_not_a_route_is_left_out(rel: str, text: str) -> None:
    found = repo_routes.read(rel, text) if repo_routes.wanted(rel) else []
    assert found == []


def _repo(root: Path) -> None:
    for rel, text in {
        "app/api/users/route.ts": "export async function GET() {}\nexport async function POST() {}",
        "app/api/internal/route.ts": "export async function GET() {}",
        "tests/app/api/fake/route.ts": "export async function GET() {}",
        "node_modules/x/app/api/dep/route.js": "export async function GET() {}",
        "server.py": FASTAPI,
    }.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def test_the_walker_follows_the_repo_scope_and_never_leaves_the_clone(tmp_path: Path) -> None:
    _repo(tmp_path)
    outside = tmp_path.parent / "outside-route.ts"
    outside.write_text("export async function GET() {}", encoding="utf-8")
    link = tmp_path / "app" / "api" / "linked"
    link.mkdir(parents=True)
    with contextlib.suppress(OSError):  # Windows without the right to make symlinks
        (link / "route.ts").symlink_to(outside)
    found, status = code_routes.scan(tmp_path, [], ["tests", "/app/api/internal"])
    assert found is not None
    paths = {(e["method"], e["path"]) for e in found["endpoints"]}
    assert ("GET, POST", "/api/users") in paths and ("GET", "/health") in paths
    assert not {p for _, p in paths} & {"/api/internal", "/api/fake", "/api/dep", "/api/linked"}
    assert status == f"ran: {len(paths)} API endpoints read" and found["capped"] is False
    assert set(found["endpoints"][0]) == {"method", "path"}  # nothing else is kept


def test_the_caps_are_said(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _repo(tmp_path)
    monkeypatch.setattr(code_routes, "MAX_ROUTES", 2)
    found, status = code_routes.scan(tmp_path, [], [])
    assert found is not None and len(found["endpoints"]) == 2 and found["capped"] is True
    assert status.endswith("(kept 2 of 7 routes)")
    monkeypatch.setattr(code_routes, "MAX_FILES", 1)
    assert code_routes.read_routes(tmp_path, [], [])["files"] == 1


def test_inventory_joins_repo_routes_with_the_live_site(db: Session) -> None:
    app = add_app(db)
    repo = [
        {"method": "GET, POST", "path": "/api/users"},
        {"method": "GET", "path": "/api/users/{id}"},
        {"method": "DELETE", "path": "/api/admin/purge"},
    ]
    visit = {"pages": [{"api_calls": [f"{app.url}/api/users?page=2"]}]}
    bundle = {"endpoints": [{"method": "Any", "url": "/api/users/{x}"}], "routes": []}
    db.add(CheckResult(app_id=app.id, source="code_scan", data={"routes": {"endpoints": repo}}))
    db.add(CheckResult(app_id=app.id, source="page_visit", data=visit))
    db.add(CheckResult(app_id=app.id, source="re_static", data=bundle))
    db.commit()
    rows = {r["path"]: r for r in inventory_lists.lists(db, app)["endpoints"]}
    # The same path from two sources is one row that names both.
    assert rows["/api/users"]["found_in"] == "Page visit and the repo"
    assert rows["/api/users"]["method"] == "GET, POST"
    assert rows["/api/users"]["access"] == "Called while logged out"
    # A run-time part is the same path whatever each source called it.
    assert rows["/api/users/{x}"]["found_in"] == "JavaScript and the repo"
    assert rows["/api/users/{x}"]["method"] == "GET"
    # Only the repo knows this one.
    assert rows["/api/admin/purge"] == {
        "method": "DELETE",
        "path": "/api/admin/purge",
        "access": "Not tested",
        "found_in": "From the repo",
    }
    assert len(rows) == 3
