"""Tests for the code scan's route map: OWASP Noir's report on the sample app in
tests/fixtures/route_map (recorded with Noir 1.5.0, the release the worker image pins), how it is
kept (code routes only, parameters, file and line, the login a guard asks for), that Noir runs
with no address, no AI and a bare environment, and the OpenAPI file reader. A test with the real
binary runs where noir is installed (the worker image) and is skipped elsewhere.
Uses: worker.jobs (code_noir, code_openapi, code_route_map). Used by: pytest.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from worker.jobs import code_noir, code_openapi, code_route_map

FIXTURES = Path(__file__).parent / "fixtures" / "route_map"
APP = FIXTURES / "app"


def recorded() -> dict[str, Any]:
    return json.loads((FIXTURES / "noir.json").read_text(encoding="utf-8"))


def routes() -> dict[tuple[str, str], dict[str, Any]]:
    found = code_noir.parse(recorded(), "app")
    return {(r["method"], r["path"]): r for r in found["routes"]}


def test_every_route_in_the_code_is_kept_with_file_and_line() -> None:
    rows = routes()
    assert len(rows) == 11
    refund = rows[("POST", "/v1/orders/:orderId/refund")]
    assert refund["file"] == "src/server.js"
    assert refund["line"] == 30
    assert refund["params"] == [{"in": "path", "name": "orderId"}, {"in": "body", "name": "reason"}]
    coupon = rows[("GET", "/v1/coupons/{code}")]
    assert coupon["file"] == "api/main.py"  # the FastAPI service beside the Express one
    assert {"in": "query", "name": "include_expired"} in coupon["params"]
    assert rows[("POST", "/v1/webhooks/stripe")]["params"] == [
        {"in": "header", "name": "stripe-signature"}
    ]


def test_a_route_only_the_api_file_lists_is_not_a_code_route() -> None:
    assert ("GET", "/v2/products/search") not in routes()
    # A route both declare keeps the code's place, not the openapi.json line.
    assert routes()[("GET", "/health")]["file"] == "src/server.js"


def test_a_guarded_route_needs_a_login() -> None:
    rows = routes()
    assert rows[("GET", "/v1/admin/users")]["access"] == "login"
    assert rows[("GET", "/v1/products")]["access"] == ""


def test_a_role_in_a_guard_is_named_and_unread_guards_prove_nothing() -> None:
    role = {"tags": [{"name": "auth", "tagger": "spring_auth", "requires": [
        {"any_of": [{"kind": "role", "value": "staff"}], "source": "@PreAuthorize"}]}]}  # fmt: skip
    assert code_noir.access(role) == "role:staff"
    unread = {"tags": [{"name": "guard", "tagger": "x", "requires": [
        {"any_of": [{"kind": "unresolved", "value": "check()"}], "source": "x"}]}]}  # fmt: skip
    assert code_noir.access(unread) == ""
    numbered = {"tags": [{"requires": [{"any_of": [{"kind": 3}], "source": "x"}]}]}
    assert code_noir.access(numbered) == "login"


def test_absolute_paths_become_repo_paths() -> None:
    report = {
        "endpoints": [
            {
                "url": "/a",
                "method": "GET",
                "protocol": "http",
                "details": {"code_paths": [{"path": "/tmp/x/repo/src/a.js", "line": 3}]},
                "params": [],
            }
        ]
    }
    row = code_noir.parse(report, "/tmp/x/repo")["routes"][0]
    assert row["file"] == "src/a.js"


def test_cli_and_socket_entries_and_unknown_methods_are_left_out() -> None:
    place = {"code_paths": [{"path": "a.js", "line": 1}], "technology": "js_express"}
    report = {
        "endpoints": [
            {"url": "cli://tool/run", "method": "CLI", "protocol": "cli", "details": place},
            {"url": "ws://hub/event", "method": "SEND", "protocol": "ws", "details": place},
            {"url": "/ok", "method": "get", "protocol": "http", "details": place},
        ]
    }
    assert [r["path"] for r in code_noir.parse(report, ".")["routes"]] == ["/ok"]


def test_noir_never_gets_an_address_the_ai_or_outside_settings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    cmd = code_noir.cmd("/repo", "/out.json")
    for flag in ("-u", "--url", "--probe", "--ai-provider", "--ai-key", "-P", "--export-webhook"):
        assert flag not in cmd
    monkeypatch.setenv("NOIR_AI_KEY", "should-not-pass")
    monkeypatch.setenv("SECFLASH_SECRET_KEY", "nor-this")
    env = code_noir._env(tmp_path)
    assert set(env) == {"PATH", "HOME", "NOIR_HOME", "LANG"}
    assert env["NOIR_HOME"] == str(tmp_path)


def test_run_reads_the_report_noir_wrote(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: dict[str, Any] = {}

    def fake_run(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen["args"], seen["env"] = args, kw["env"]
        out = Path(args[args.index("-o") + 1])
        out.write_text(json.dumps(recorded()), encoding="utf-8")
        return subprocess.CompletedProcess(args, 0, None, "")

    monkeypatch.setattr(code_noir.shutil, "which", lambda name: "/usr/local/bin/noir")
    monkeypatch.setattr(code_noir.subprocess, "run", fake_run)
    found, note = code_noir.run(APP, tmp_path)
    assert found is not None
    assert note == "ran: 11 routes"
    assert "NOIR_AI_KEY" not in seen["env"]


def test_run_without_noir_says_so(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(code_noir.shutil, "which", lambda name: None)
    assert code_noir.run(APP, tmp_path) == (None, "not installed")
    assert code_route_map.scan(APP, tmp_path, [], []) == (None, "not installed")


def test_a_failed_run_is_noted_not_raised(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(code_noir.shutil, "which", lambda name: "/usr/local/bin/noir")
    monkeypatch.setattr(
        code_noir.subprocess,
        "run",
        lambda args, **kw: subprocess.CompletedProcess(args, 1, None, "boom"),
    )
    found, note = code_noir.run(APP, tmp_path)
    assert found is None
    assert note.startswith("failed: noir exited 1")


def test_the_route_map_adds_the_openapi_file_and_applies_the_scope(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        code_noir, "run", lambda root, work: (code_noir.parse(recorded(), "app"), "ran")
    )
    found, note = code_route_map.scan(APP, tmp_path, [], ["api/**"])
    assert found is not None
    assert all(r["file"] != "api/main.py" for r in found["routes"])
    assert found["openapi"]["files"] == ["openapi.json"]
    assert "openapi.json" in note


# --- the OpenAPI file ---------------------------------------------------------------------------


def test_openapi_operations_are_read_from_the_repo() -> None:
    spec = code_openapi.read(APP, [], [])
    assert spec is not None
    ops = {(o["method"], o["path"]) for o in spec["operations"]}
    assert ("DELETE", "/v1/cart/items/{itemId}") in ops
    assert ("GET", "/v2/products/search") in ops
    assert len(ops) == 7


def test_swagger_base_path_and_yaml(tmp_path: Path) -> None:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "swagger.yaml").write_text(
        "swagger: '2.0'\nbasePath: /api\npaths:\n  /pets/{id}:\n    get: {}\n    put: {}\n",
        encoding="utf-8",
    )
    (tmp_path / "openapi-notes.json").write_text('{"title": "not a spec"}', encoding="utf-8")
    spec = code_openapi.read(tmp_path, [], [])
    assert spec is not None
    assert spec["files"] == ["docs/swagger.yaml"]
    assert {(o["method"], o["path"]) for o in spec["operations"]} == {
        ("GET", "/api/pets/{id}"),
        ("PUT", "/api/pets/{id}"),
    }


def test_no_api_file_is_none(tmp_path: Path) -> None:
    (tmp_path / "index.js").write_text("module.exports = {}", encoding="utf-8")
    assert code_openapi.read(tmp_path, [], []) is None


@pytest.mark.skipif(shutil.which("noir") is None, reason="noir is installed in the worker image")
def test_the_real_noir_reads_the_sample_app(tmp_path: Path) -> None:
    found, note = code_noir.run(APP, tmp_path)
    assert found is not None, note
    paths = {(r["method"], r["path"]) for r in found["routes"]}
    assert ("POST", "/v1/orders/:orderId/refund") in paths
    assert ("GET", "/v2/products/search") not in paths
    assert not any(k.startswith("NOIR_AI") for k in os.environ if k in code_noir._env(tmp_path))
