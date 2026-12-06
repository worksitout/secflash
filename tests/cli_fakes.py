"""A fake SecFlash for the secflash CLI's tests: an httpx MockTransport that answers check_packages
over JSON-RPC with the verdicts a test sets per package name, and check_file with the findings a
test sets per path (or a refusal), and records each call.
Uses: httpx. Used by: tests/test_safe_installs.py, tests/test_install_hooks.py,
tests/test_agent_plugs.py.
"""

import json
import time
from typing import Any

import httpx

TOKEN = "sfm_SafeInstallToken_abc123"
URL = "https://secflash.example"
ENV = {"SECFLASH_URL": URL, "SECFLASH_TOKEN": TOKEN}


class FakeSecFlash:
    def __init__(self, said: dict[str, tuple[str, list[tuple[str, str]]]] | None = None) -> None:
        self.said = said or {}
        self.calls: list[dict[str, Any]] = []
        self.status = 200
        self.delay = 0.0
        # check_file: the findings per path, the calls, and a refusal text to answer with.
        self.findings: dict[str, list[dict[str, Any]]] = {}
        self.files: list[dict[str, Any]] = []
        self.file_error = ""

    def handle(self, request: httpx.Request) -> httpx.Response:
        if self.delay:
            time.sleep(self.delay)
        if self.status != 200:
            return httpx.Response(self.status, text="down")
        assert request.headers["authorization"] == f"Bearer {TOKEN}"
        body = json.loads(request.content)
        assert body["method"] == "tools/call"
        args = body["params"]["arguments"]
        if body["params"]["name"] == "check_file":
            self.files.append(args)
            if self.file_error:
                result = {"content": [{"type": "text", "text": self.file_error}], "isError": True}
            else:
                found = {"findings": self.findings.get(args["path"], []), "complete": True}
                result = {
                    "content": [{"type": "text", "text": json.dumps(found)}],
                    "structuredContent": found,
                    "isError": False,
                }
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})
        assert body["params"]["name"] == "check_packages"
        self.calls.append(args)
        rows = []
        for p in args["packages"]:
            verdict, reasons = self.said.get(p["name"], ("allow", []))
            rows.append(
                {
                    "name": p["name"],
                    "verdict": verdict,
                    "reasons": [{"code": c, "verdict": verdict, "text": t} for c, t in reasons],
                }
            )
        order = {"allow": 0, "ask": 1, "block": 2}
        top = max((r["verdict"] for r in rows), key=order.__getitem__)
        value = {"ecosystem": args["ecosystem"], "verdict": top, "packages": rows}
        result = {
            "content": [{"type": "text", "text": json.dumps(value)}],
            "structuredContent": value,
            "isError": False,
        }
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    def http(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))


MADE_UP = ("block", [("missing", "This package does not exist on npm; the name looks made up.")])
NEW = ("ask", [("new_package", "fresh-thing was first published today.")])
