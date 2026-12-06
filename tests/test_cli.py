"""Tests for secflash-cli against a fake MCP server (httpx MockTransport, no database): the exit
codes (pass, new issues at or above --fail-on, usage and connection errors, a scan that didn't
finish in time, a token that may not scan), Ask first waiting and timing out, the token never
showing in output, JSON and event-stream replies, the session header, app lookup by address and
the issues listing, and --preview-url (fail-on counts issues new versus the parent app; a pending
preview exits 4). The same client against the real server is in tests/test_mcp_scans.py.

Uses: httpx, secflash_cli. Used by: pytest.
"""

import io
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from secflash_cli.main import ASK_FIRST_HELP, clean, parse_wait, run
from secflash_cli.mcp import mask

TOKEN = "sfm_TestToken_abc123"
URL = "https://secflash.example"


def issue(i: int, sev: str, title: str = "") -> dict[str, Any]:
    return {
        "id": i,
        "app_id": 7,
        "severity": sev,
        "category": "security",
        "title": title or f"Issue {i}",
        "location": "https://shop.example/",
        "status": "open",
        "last_seen": "2026-10-23T10:00:00+00:00",
    }


class FakeSecFlash:
    """Answers initialize and the tools the CLI calls; each test sets what the tools say."""

    def __init__(self, *, sse: bool = False, session: str | None = None) -> None:
        self.sse = sse
        self.session = session
        self.requests: list[httpx.Request] = []
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.status = 200
        self.run_scan: list[dict[str, Any] | str] = [
            {"scan_id": 42, "status": "queued", "checks": ["headers", "tls"]}
        ]
        self.scan_states = ["queued", "running", "done"]
        self.new_issues: list[dict[str, Any]] = []
        self.open_issues = [issue(1, "critical"), issue(2, "medium"), issue(3, "info")]
        self.apps = [{"id": 7, "name": "Shop", "url": "https://shop.example"}]
        self.refuse: dict[str, str] = {}
        self.compare: dict[str, Any] | None = None  # parent_compare on a preview's scan

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _tool(self, name: str, args: dict[str, Any]) -> dict[str, Any] | str:
        """A value, or a str for a refusal (isError)."""
        if name in self.refuse:
            return self.refuse[name]
        if name == "get_apps":
            return {"projects": [], "apps": self.apps}
        if name == "run_scan":
            return self.run_scan.pop(0) if len(self.run_scan) > 1 else self.run_scan[0]
        if name == "get_scans":
            state = self.scan_states.pop(0) if len(self.scan_states) > 1 else self.scan_states[0]
            out: dict[str, Any] = {
                "scan_id": args["scan_id"],
                "app_id": 7,
                "app_name": "Shop",
                "status": state,
                "progress": "1/2",
                "jobs": [],
            }
            if state in ("done", "failed", "cancelled"):
                counts = {
                    k: sum(1 for i in self.new_issues if i["severity"] == k)
                    for k in ("critical", "medium", "info")
                }
                out |= {
                    "scores": {
                        "groups": {"security": 81, "email": 64, "speed": None},
                        "overall": 74,
                    },
                    "failed_checks": [],
                    "report_url": f"{URL}/reports/{args['scan_id']}",
                    "new_issue_counts": counts,
                    "new_issues": self.new_issues,
                }
                if self.compare is not None:
                    out["parent_compare"] = self.compare
            return out
        if name == "get_issues":
            want = args.get("severity")
            rows = [i for i in self.open_issues if want in (None, i["severity"])]
            off, lim = args.get("offset", 0), args.get("limit", 50)
            page = rows[off : off + lim]
            nxt = off + lim if off + lim < len(rows) else None
            return {"issues": page, "total": len(rows), "next_offset": nxt}
        return f"Unknown tool {name!r}."

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status, json={"error": "invalid_token"})
        body = json.loads(request.content)
        headers = {"mcp-session-id": self.session} if self.session else {}
        if "id" not in body:
            return httpx.Response(202, headers=headers)
        if body["method"] == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "SecFlash", "version": "0.4.0"},
            }
        else:
            name, args = body["params"]["name"], body["params"]["arguments"]
            self.calls.append((name, args))
            value = self._tool(name, args)
            if isinstance(value, str):
                result = {"content": [{"type": "text", "text": value}], "isError": True}
            else:
                result = {
                    "content": [{"type": "text", "text": json.dumps(value)}],
                    "structuredContent": value,
                    "isError": False,
                }
        msg = {"jsonrpc": "2.0", "id": body["id"], "result": result}
        if self.sse:
            text = ": ping\n\nevent: message\ndata: " + json.dumps(msg) + "\n\n"
            return httpx.Response(
                200, headers={**headers, "content-type": "text/event-stream"}, text=text
            )
        return httpx.Response(200, headers=headers, json=msg)


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def sleep(self, s: float) -> None:
        self.t += s

    def now(self) -> float:
        return self.t


def cli(fake: FakeSecFlash, *argv: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    out, err, clock = io.StringIO(), io.StringIO(), Clock()
    code = run(
        list(argv),
        {"SECFLASH_TOKEN": TOKEN} if env is None else env,
        http=httpx.Client(transport=fake.transport()),
        out=out,
        err=err,
        sleep=clock.sleep,
        clock=clock.now,
    )
    return code, out.getvalue(), err.getvalue()


def scan(fake: FakeSecFlash, *more: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    return cli(fake, "scan", "--url", URL, "--app", "7", *more, env=env)


def test_clean_scan_passes_and_prints_a_summary() -> None:
    fake = FakeSecFlash()
    fake.new_issues = [issue(9, "info")]
    code, out, err = scan(fake, "--checks", "headers,tls")
    assert code == 0, err
    assert fake.calls[0] == ("run_scan", {"app_id": 7, "checks": ["headers", "tls"]})
    assert "Scores: Security 81, Email and domain 64 · overall 74" in out
    assert "Open now: 1 critical, 1 medium, 1 info" in out
    assert "New in this scan: 0 critical, 0 medium, 1 info" in out
    assert f"Report: {URL}/reports/42" in out and "Passed" in out
    first = json.loads(fake.requests[0].content)
    assert first["method"] == "initialize" and str(fake.requests[0].url) == f"{URL}/api/mcp"
    assert json.loads(fake.requests[1].content)["method"] == "notifications/initialized"
    assert fake.requests[2].headers["mcp-protocol-version"] == "2025-11-25"
    assert all(r.headers["authorization"] == f"Bearer {TOKEN}" for r in fake.requests)


@pytest.mark.parametrize(
    ("fail_on", "new", "code"),
    [
        ("critical", ["critical"], 1),
        ("critical", ["medium"], 0),
        ("medium", ["medium"], 1),
        ("medium", ["info"], 0),
        ("none", ["critical"], 0),
    ],
)
def test_fail_on_decides_the_exit_code(fail_on: str, new: list[str], code: int) -> None:
    fake = FakeSecFlash()
    fake.new_issues = [issue(i, s, f"New {s}") for i, s in enumerate(new)]
    got, out, _ = scan(fake, "--fail-on", fail_on)
    assert got == code
    if new[0] in ("critical", "medium"):
        assert f"New {new[0]}" in out  # the blocking-level ones are listed by name


def test_event_stream_replies_and_session_header() -> None:
    fake = FakeSecFlash(sse=True, session="sess-1")
    fake.new_issues = [issue(5, "critical")]
    code, out, _ = scan(fake)
    assert code == 1 and "1 new issue(s) at or above critical" in out
    assert "mcp-session-id" not in fake.requests[0].headers
    assert all(r.headers["mcp-session-id"] == "sess-1" for r in fake.requests[1:])


def test_ask_first_waits_for_the_approval() -> None:
    fake = FakeSecFlash()
    waiting = {"status": "waiting_for_approval", "approval_id": 3, "tool": "run_scan"}
    fake.run_scan = [waiting, waiting, {"scan_id": 43, "status": "queued", "checks": ["headers"]}]
    code, out, _ = scan(fake)
    assert code == 0
    assert "waiting for approval 3" in out and "Started scan 43" in out
    assert [c for c in fake.calls if c[0] == "run_scan"] == [("run_scan", {"app_id": 7})] * 3


def test_ask_first_not_answered_in_time_exits_4() -> None:
    fake = FakeSecFlash()
    fake.run_scan = [{"status": "waiting_for_approval", "approval_id": 3, "tool": "run_scan"}]
    code, _, err = scan(fake, "--wait", "1m")
    assert code == 4 and ASK_FIRST_HELP in err


@pytest.mark.parametrize(
    "refusal",
    [
        "This token isn't allowed to use run_scan (Start reports). The owner can allow it.",
        "This token is read-only, so it can't use run_scan (Start reports).",
        "The owner denied this request in SecFlash (approval 4), so it didn't run.",
    ],
)
def test_blocked_or_denied_token_exits_4(refusal: str) -> None:
    fake = FakeSecFlash()
    fake.refuse["run_scan"] = refusal
    code, _, err = scan(fake)
    assert code == 4 and refusal in err


def test_ask_first_on_a_read_tool_exits_4() -> None:
    fake = FakeSecFlash()
    real = fake._tool

    def tool(name: str, args: dict[str, Any]) -> dict[str, Any] | str:
        if name == "get_scans":
            return {"status": "waiting_for_approval", "approval_id": 8, "tool": name}
        return real(name, args)

    fake._tool = tool  # type: ignore[method-assign]
    code, _, err = scan(fake)
    assert code == 4 and "get_scans is set to Ask first" in err


def test_rejected_token_exits_4() -> None:
    fake = FakeSecFlash()
    fake.status = 401
    code, _, err = scan(fake)
    assert code == 4 and "refused the token" in err


def test_scan_that_doesnt_finish_in_time_exits_3(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    fake.scan_states = ["running"]
    out_file = tmp_path / "out.json"
    code, _, err = scan(fake, "--wait", "2m", "--json", str(out_file))
    assert code == 3 and "didn't finish within 2m" in err and f"{URL}/reports/42" in err
    assert json.loads(out_file.read_text()) == {"scan_id": 42, "status": "running", "exit": 3}


def test_json_output_has_the_new_issues(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    fake.new_issues = [issue(5, "medium")]
    out_file = tmp_path / "out.json"
    code, _, _ = scan(fake, "--fail-on", "medium", "--json", str(out_file))
    data = json.loads(out_file.read_text())
    assert code == 1 and data["exit"] == 1 and data["new_issue_counts"]["medium"] == 1
    assert data["new_issues"][0]["id"] == 5 and data["report_url"] == f"{URL}/reports/42"


def test_usage_and_server_errors_exit_2() -> None:
    fake = FakeSecFlash()
    assert scan(fake, env={})[0] == 2  # no SECFLASH_TOKEN
    assert scan(fake, "--wait", "soon")[0] == 2
    assert cli(fake, "scan", "--url", "secflash.example", "--app", "7")[0] == 2
    assert cli(fake, "scan", "--url", URL, "--app", "shop")[0] == 2
    fake.refuse["run_scan"] = "Can't scan Shop: the app is pending approval."
    code, _, err = scan(fake)
    assert code == 2 and "pending" in err
    fake = FakeSecFlash()
    fake.scan_states = ["failed"]
    assert scan(fake)[0] == 2
    fake = FakeSecFlash()
    fake.status = 500
    assert scan(fake)[0] == 2


def test_unreachable_server_exits_2() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    out, err = io.StringIO(), io.StringIO()
    code = run(
        ["scan", "--url", URL, "--app", "7"],
        {"SECFLASH_TOKEN": TOKEN},
        http=httpx.Client(transport=httpx.MockTransport(down)),
        out=out,
        err=err,
    )
    assert code == 2 and "Can't reach SecFlash" in err.getvalue()


def test_the_token_never_shows() -> None:
    fake = FakeSecFlash()
    fake.refuse["run_scan"] = f"Bad request from Bearer {TOKEN} and sfm_OtherToken9"
    code, out, err = scan(fake)
    assert code == 2 and TOKEN not in out + err and "sfm_OtherToken9" not in err
    assert "sfm_****" in err
    assert mask(f"x {TOKEN} y", TOKEN) == "x sfm_**** y"


def test_app_by_address() -> None:
    fake = FakeSecFlash()
    code, _, _ = cli(fake, "scan", "--url", URL + "/api/mcp/", "--app", "https://Shop.example/")
    assert code == 0 and fake.calls[0] == ("get_apps", {})
    assert fake.calls[1] == ("run_scan", {"app_id": 7})
    code, _, err = cli(fake, "scan", "--url", URL, "--app", "https://other.example")
    assert code == 2 and "No app at https://other.example" in err


def test_issues_lists_every_page(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    fake.open_issues = [issue(i, "medium", f"::warning::Issue {i}") for i in range(250)]
    out_file = tmp_path / "issues.json"
    code, out, _ = cli(
        fake, "issues", "--url", URL, "--app", "7", "--severity", "medium", "--json", str(out_file)
    )
    assert code == 0 and "250 open issue(s)" in out
    assert "::warning::" not in out  # a scanned site's text can't become a runner command
    assert [c[1]["offset"] for c in fake.calls] == [0, 200]
    assert len(json.loads(out_file.read_text())["issues"]) == 250
    assert not any(c[0] == "run_scan" for c in fake.calls)  # read only


def test_helpers() -> None:
    assert parse_wait("30m") == 1800 and parse_wait("90s") == 90 and parse_wait("1h30m") == 5400
    assert parse_wait("5") == 300
    assert clean("a\x1b[31mb\nc::set-env") == "a [31mb c: :set-env"


def test_key_fragments_never_reach_the_log_or_json(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    leak = issue(8, "critical", "Stripe secret key in a script")
    leak["location"] = "https://shop.example/app.js#stripe:sk_l…9xQ2"
    fake.new_issues = [leak]
    fake.open_issues = [leak]
    out_file = tmp_path / "out.json"
    code, out, _ = scan(fake, "--json", str(out_file))
    assert code == 1
    assert "https://shop.example/app.js" in out and "sk_l" not in out and "#stripe" not in out
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved["new_issues"][0]["location"] == "https://shop.example/app.js"
    _, listed, _ = cli(fake, "issues", "--url", URL, "--app", "7")
    assert "app.js" in listed and "sk_l" not in listed


class FlakySecFlash(FakeSecFlash):
    """Drops the connection on the first few get_scans polls."""

    def __init__(self, drops: int) -> None:
        super().__init__()
        self.drops = drops

    def handle(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body.get("params", {}).get("name") == "get_scans" and self.drops > 0:
            self.drops -= 1
            raise httpx.ConnectError("connection reset", request=request)
        return super().handle(request)


def test_a_dropped_connection_while_waiting_is_retried() -> None:
    code, out, err = scan(FlakySecFlash(drops=2))
    assert code == 0, err
    assert "Trying again" in err and "Passed" in out


def test_a_server_that_stays_away_still_exits_2() -> None:
    code, _, err = scan(FlakySecFlash(drops=50))
    assert code == 2 and "Can't reach SecFlash" in err


def _compare(new: list[dict[str, Any]], scanned: bool = True) -> dict[str, Any]:
    return {
        "parent_id": 7,
        "parent_name": "Shop",
        "parent_scanned": scanned,
        "new_vs_parent": new,
        "new_vs_parent_counts": {
            k: sum(1 for i in new if i["severity"] == k) for k in ("critical", "medium", "info")
        },
        "only_on_parent": [],
    }


def test_preview_fails_only_on_issues_new_versus_the_parent(tmp_path: Path) -> None:
    fake = FakeSecFlash()
    preview = "https://shop-pr-12.vercel.app"
    fake.run_scan = [
        {"scan_id": 43, "status": "queued", "checks": ["headers"], "preview_app_id": 9}
    ]
    # New in the preview's own history, but the live site has it too: passes.
    fake.new_issues = [issue(1, "critical", "Old critical")]
    fake.compare = _compare([])
    out_file = tmp_path / "r.json"
    code, out, err = scan(fake, "--preview-url", preview, "--json", str(out_file))
    assert code == 0, err
    assert ("run_scan", {"app_id": 7, "preview_url": preview}) in fake.calls
    assert ("get_issues", {"app_id": 9, "severity": "critical", "limit": 1}) in fake.calls
    assert "New versus Shop: 0 critical, 0 medium, 0 info" in out
    assert "Passed: no new issues than the app" in out
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["preview_app_id"] == 9 and data["new_vs_parent_counts"]["critical"] == 0
    # A critical the live site doesn't have fails the build.
    fake = FakeSecFlash()
    fake.run_scan = [{"scan_id": 44, "status": "queued", "preview_app_id": 9}]
    fake.compare = _compare([issue(5, "critical", "New login bug")])
    code, out, _ = scan(fake, "--preview-url", preview)
    assert code == 1 and "New login bug" in out and "than the app" in out


def test_preview_outside_the_patterns_exits_4() -> None:
    fake = FakeSecFlash()
    fake.run_scan = [
        {"status": "pending", "preview_app_id": 9, "note": "evil.example waits for approval."}
    ]
    code, _, err = scan(fake, "--preview-url", "https://evil.example")
    assert code == 4 and "waits for approval" in err
    assert not any(name == "get_scans" for name, _ in fake.calls)


def test_preview_without_a_comparison_is_an_error() -> None:
    fake = FakeSecFlash()
    fake.run_scan = [{"scan_id": 45, "status": "queued", "preview_app_id": 9}]
    code, _, err = scan(fake, "--preview-url", "https://shop-pr-1.vercel.app")
    assert code == 2 and "compare" in err
    assert scan(FakeSecFlash(), "--preview-url", "shop-pr-1.vercel.app")[0] == 2
