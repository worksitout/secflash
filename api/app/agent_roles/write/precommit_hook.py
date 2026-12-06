#!/usr/bin/env python3
# SecFlash pre-commit check: sends each staged source file to your SecFlash server's check_file
# tool and stops the commit when a critical, high or medium finding comes back.
# Uses: git and the Python standard library; SECFLASH_URL (your SecFlash address) and
# SECFLASH_TOKEN (an MCP token that allows check_file). Used by: git, saved as .git/hooks/pre-commit
# (app.agent_roles serves this text on the MCP page, Agent prompts).
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

URL = os.environ.get("SECFLASH_URL", "").rstrip("/")
TOKEN = os.environ.get("SECFLASH_TOKEN", "")
STOP_ON = ("critical", "high", "medium")
CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")  # no cursor moves from the server
MAX_FILES = 30  # check_file takes 30 files a minute per token
MAX_BYTES = 512_000
ENDINGS = (
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte",
    ".rb", ".rake", ".php", ".java", ".kt", ".cs", ".rs", ".swift", ".m", ".mm", ".sql",
    ".erb", ".haml", ".slim", ".twig", ".cshtml", ".razor", ".yaml", ".yml",
    ".go", ".ex", ".exs", ".c", ".h", ".cc", ".cpp", ".hpp", ".dart", ".scala", ".lua", ".vb",
    ".clj", ".cljs", ".cls", ".trigger", ".sh", ".bash", ".pl", ".pm", ".cr", ".r",
)  # fmt: skip


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout  # noqa: S603, S607


def staged() -> list[str]:
    out = git("diff", "--cached", "--name-only", "--diff-filter=ACM", "-z").decode(
        "utf-8", "replace"
    )
    names = [n for n in out.split("\0") if n]
    return [
        n for n in names if n.lower().endswith(ENDINGS) or n.rsplit("/", 1)[-1].startswith(".env")
    ]


def check(path: str, text: str) -> dict[str, Any]:
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "check_file", "arguments": {"path": path, "content": text}},
    }
    req = urllib.request.Request(  # noqa: S310 (your own SecFlash address)
        URL + "/api/mcp",
        data=json.dumps(body).encode(),
        headers={
            "Authorization": "Bearer " + TOKEN,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310
        result = json.loads(r.read())["result"]
    if result.get("isError"):
        raise RuntimeError(result["content"][0]["text"])
    value = result.get("structuredContent") or json.loads(result["content"][0]["text"])
    return dict(value.get("result", value))


def main() -> int:
    if not URL or not TOKEN:
        print("SecFlash: set SECFLASH_URL and SECFLASH_TOKEN to check files before a commit.")
        return 0
    files = staged()
    stop = 0
    for path in files[:MAX_FILES]:
        raw = git("show", ":" + path)
        if len(raw) > MAX_BYTES or b"\0" in raw:
            continue
        try:
            found = check(path, raw.decode("utf-8", "replace"))
        except (urllib.error.URLError, OSError) as exc:
            print(f"SecFlash: couldn't reach {URL} ({exc}); the commit goes ahead unchecked.")
            return 0
        except RuntimeError as exc:
            print(f"SecFlash: {path}: {exc}")
            return 1
        for f in found.get("findings", []):
            where = f"{path}:{f['line'] or '?'}"
            line = f"{where} {f['code']} {f['severity']}: {f['what']} Fix: {f['fix']}"
            print(CONTROL.sub("", line))
            stop += f["severity"] in STOP_ON
        if found.get("complete") is False:
            print(f"SecFlash: {path}: the Opengrep rules didn't run this time (server busy).")
    if len(files) > MAX_FILES:
        print(f"SecFlash: checked {MAX_FILES} of {len(files)} files; the code scan reads the rest.")
    if stop:
        print(f"SecFlash: {stop} finding(s) to fix before this commit (skip once: --no-verify).")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
