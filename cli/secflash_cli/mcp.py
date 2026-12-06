"""A small MCP client for SecFlash's /api/mcp: JSON-RPC over streamable HTTP with a bearer token.
It sends initialize (and keeps the Mcp-Session-Id a server may hand out), then tools/call, and
reads the reply whether it comes as plain JSON or as a server-sent event stream. Errors never
carry the token: every message is masked before it leaves this module.
Uses: httpx. Used by: secflash_cli.main, tests/test_cli.py.
"""

import contextlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

PROTOCOL_VERSION = "2025-11-25"  # the newest one reached through the initialize handshake
TOKEN_SHAPE = re.compile(r"sfm_[A-Za-z0-9_\-]+")
# Words in SecFlash's refusals that mean the token itself may not make the call.
NOT_ALLOWED = ("isn't allowed to use", "is read-only", "admins only", "denied this request")


def mask(text: str, token: str = "") -> str:
    """text with the token (and anything shaped like an sfm_ token) replaced by sfm_****."""
    if token:
        text = text.replace(token, "sfm_****")
    return TOKEN_SHAPE.sub("sfm_****", text)


class McpError(Exception):
    """A call that couldn't be made or was refused. denied: the token may not do it. transient:
    the network or the server hiccuped (worth trying again while waiting for a scan)."""

    def __init__(self, message: str, *, denied: bool = False, transient: bool = False) -> None:
        super().__init__(message)
        self.denied = denied
        self.transient = transient


@dataclass
class ToolResult:
    """A tool's answer: ok, the structured value (or the text parsed as JSON) and its text."""

    ok: bool
    data: Any
    text: str


@dataclass
class McpClient:
    endpoint: str
    token: str
    http: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=60))
    session_id: str | None = None
    protocol: str | None = None
    _next_id: int = 0

    def _headers(self) -> dict[str, str]:
        h = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
        }
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.protocol:
            h["MCP-Protocol-Version"] = self.protocol
        return h

    def _post(self, body: dict[str, Any]) -> httpx.Response:
        try:
            r = self.http.post(self.endpoint, headers=self._headers(), json=body)
        except httpx.HTTPError as exc:
            raise McpError(
                mask(f"Can't reach SecFlash at {self.endpoint}: {exc}", self.token),
                transient=True,
            ) from None
        if r.status_code in (401, 403):
            raise McpError(
                "SecFlash refused the token (wrong, revoked or expired). Make a new one in "
                "SecFlash → MCP → Tokens and put it in SECFLASH_TOKEN.",
                denied=True,
            )
        if r.status_code == 404:
            raise McpError(f"No MCP server at {self.endpoint}. Check --url.")
        if r.status_code >= 400:
            raise McpError(
                mask(f"SecFlash answered {r.status_code}: {r.text[:300]}", self.token),
                transient=r.status_code >= 500,
            )
        sid = r.headers.get("mcp-session-id")
        if sid:
            self.session_id = sid
        return r

    def _request(self, method: str, params: dict[str, Any]) -> Any:
        self._next_id += 1
        rid = self._next_id
        r = self._post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        msg = _reply(r, rid)
        if msg is None:
            raise McpError(f"SecFlash sent no answer to {method}.")
        if "error" in msg:
            err = msg["error"] or {}
            raise McpError(mask(f"SecFlash: {err.get('message', err)}", self.token))
        return msg.get("result")

    def initialize(self) -> dict[str, Any]:
        result = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "secflash-cli", "version": "0.1.0"},
            },
        )
        result = result if isinstance(result, dict) else {}
        self.protocol = str(result.get("protocolVersion") or PROTOCOL_VERSION)
        # A notification: no id, no answer to wait for (202 or an empty body).
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def call(self, tool: str, arguments: dict[str, Any]) -> ToolResult:
        """Call a tool. A refusal comes back as ok=False with SecFlash's reason as text."""
        result = self._request("tools/call", {"name": tool, "arguments": arguments})
        if not isinstance(result, dict):
            raise McpError(f"SecFlash sent an answer to {tool} this tool doesn't understand.")
        text = "".join(
            c.get("text", "") for c in result.get("content") or [] if c.get("type") == "text"
        )
        text = mask(text, self.token)
        if result.get("isError"):
            return ToolResult(False, None, text)
        data = result.get("structuredContent")
        if isinstance(data, dict) and set(data) == {"result"}:
            data = data["result"]  # a tool returning a non-object is wrapped this way
        if data is None:
            try:
                data = json.loads(text)
            except ValueError:
                data = text
        return ToolResult(True, data, text)

    def call_ok(self, tool: str, arguments: dict[str, Any], *, may_wait: bool = False) -> Any:
        """Call a tool and return its value; a refusal raises McpError (denied when the token
        may not make the call). Only a may_wait call hands back an Ask first "waiting" answer;
        for any other tool that is a denial too, since nobody approves every poll."""
        out = self.call(tool, arguments)
        if not out.ok:
            raise McpError(out.text or f"{tool} failed.", denied=is_denied(out.text))
        waiting = isinstance(out.data, dict) and out.data.get("status") == "waiting_for_approval"
        if waiting and not may_wait:
            raise McpError(
                f"{tool} is set to Ask first for this token. Set it to Allow in SecFlash → MCP "
                "→ Tokens → Permissions (reads are allowed by default).",
                denied=True,
            )
        return out.data


def is_denied(text: str) -> bool:
    return any(w in text for w in NOT_ALLOWED)


def _reply(r: httpx.Response, rid: int) -> dict[str, Any] | None:
    """The JSON-RPC answer with id rid, from a JSON body or an event stream."""
    if not r.content.strip():
        return None
    kind = r.headers.get("content-type", "")
    if "text/event-stream" in kind:
        messages = list(_events(r.text))
    else:
        try:
            body = r.json()
        except ValueError:
            raise McpError("SecFlash sent something that isn't JSON. Check --url.") from None
        messages = body if isinstance(body, list) else [body]
    for m in messages:
        if isinstance(m, dict) and m.get("id") == rid and ("result" in m or "error" in m):
            return m
    return None


def _events(text: str) -> list[Any]:
    """The JSON messages in a server-sent event stream (data lines of each event)."""
    out: list[Any] = []
    data: list[str] = []
    for line in [*text.splitlines(), ""]:
        if not line.strip():
            if data:
                with contextlib.suppress(ValueError):  # a non-JSON event is skipped
                    out.append(json.loads("\n".join(data)))
                data = []
            continue
        if line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
    return out
