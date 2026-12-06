"""secflash (also secflash-cli): `login`, `safe`, `setup` and `hook` are the safe-install commands
(secflash_cli.creds, safe, setup_cmds, hooks; dispatch picks them). The rest of this file is the
CI part: run a SecFlash report from CI, or read an app's open issues. A client of a running
SecFlash over its MCP endpoint with an sfm_ token from SECFLASH_TOKEN, so every MCP rule holds
(per-tool Allow / Ask first / Block, 5 scans an hour per token, no attack-style checks, pending
apps wait). `scan` starts a scan, waits for it, prints the scores and the new issues and exits
0 ok, 1 new issues at or above --fail-on, 2 usage, connection or scan error, 3 not finished in
time, 4 the token may not do it (Block, Ask first not answered in time, or a preview address
outside the app's preview patterns, which waits for the owner's approval). With --preview-url it
scans a preview of --app at that address, and --fail-on counts the issues new versus the app.
Uses: secflash_cli (mcp, creds, safe, setup_cmds, hooks), argparse. Used by: the secflash and
secflash-cli commands, action.yml, cli/Dockerfile.
"""

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import urlsplit

import httpx

from secflash_cli import creds, hooks, safe, setup_cmds
from secflash_cli.mcp import McpClient, McpError, mask

OK, FAILED, ERROR, TIMEOUT, DENIED = 0, 1, 2, 3, 4
POLL_S = 10
MAX_HICCUPS = 5  # network errors in a row while waiting before giving up
ENDED = ("done", "failed", "cancelled")
SEVERITIES = ("critical", "medium", "info")
FAIL_ON = {"critical": ("critical",), "medium": ("critical", "medium"), "none": ()}
GROUP_NAMES = {
    "security": "Security",
    "exposure": "Exposure",
    "speed": "Speed",
    "email": "Email and domain",
}
ASK_FIRST_HELP = (
    "Approve it in SecFlash → MCP → Approvals, or set run_scan to Allow for this token."
)


class Usage(Exception):
    """A wrong flag or value: exit 2 with the message."""


@dataclass
class Io:
    """Where text goes, masked so the token never shows, plus the clock (tests replace both)."""

    token: str
    out: TextIO
    err: TextIO
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic

    def say(self, text: str = "") -> None:
        print(mask(text, self.token), file=self.out)

    def warn(self, text: str) -> None:
        print(mask(text, self.token), file=self.err)


def clean(value: Any) -> str:
    """Text quoted from a scanned site (titles, locations) made safe for a CI log: no control
    characters or escape codes, and no "::" that a runner could read as a workflow command."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value or ""))
    return text.replace("::", ": :")[:300]


def where(issue: dict[str, Any]) -> str:
    """An issue's place for a CI log: the address only. The part after "#" can hold a masked
    key's first and last characters (leaked-key findings), and CI logs may be public."""
    return clean(str(issue.get("location") or "").split("#", 1)[0])


def public(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Issues for the --json file, with the same trimmed places as the log."""
    return [{**i, "location": where(i)} if i.get("location") else i for i in issues]


def parse_wait(text: str) -> float:
    """Seconds in "30m", "90s", "1h" or "1h30m"; a bare number is minutes."""
    raw = text.strip().lower()
    if re.fullmatch(r"\d+(\.\d+)?", raw):
        return float(raw) * 60
    parts = re.findall(r"(\d+(?:\.\d+)?)([smh])", raw)
    if not parts or "".join(n + u for n, u in parts) != raw:
        raise Usage(f"--wait {text!r}: use a time like 30m, 90s or 1h.")
    return sum(float(n) * {"s": 1, "m": 60, "h": 3600}[u] for n, u in parts)


def base_url(url: str) -> str:
    """SecFlash's own address from --url (an address ending in /api/mcp is fine too)."""
    url = url.strip().rstrip("/")
    url = url.removesuffix("/api/mcp")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise Usage(f"--url {url!r}: give SecFlash's address, like https://secflash.example.")
    return url


def _origin(url: str) -> str:
    p = urlsplit(url.strip())
    return f"{p.scheme.lower()}://{p.netloc.lower()}"


def resolve_app(client: McpClient, app: str) -> int:
    """The app id from --app: an id as is, an address looked up with get_apps."""
    if app.strip().isdigit():
        return int(app)
    if "://" not in app:
        raise Usage(f"--app {app!r}: give the app's id or its address (https://...).")
    want = _origin(app)
    apps = client.call_ok("get_apps", {}).get("apps", [])
    for a in apps:
        if _origin(str(a.get("url", ""))) == want:
            return int(a["id"])
    raise McpError(f"No app at {want} in SecFlash. Add it in the dashboard first.")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secflash-cli",
        description="Run a SecFlash report from CI. The token comes from SECFLASH_TOKEN only.",
        epilog="Safe installs and the live code check: secflash login; secflash safe npm install "
        "x; secflash setup (lists the agents); secflash hook pre-bash|post-edit --client <agent>.",
    )
    sub = p.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--url",
        default=os.environ.get("SECFLASH_URL", ""),
        help="SecFlash's address, e.g. https://secflash.example (or SECFLASH_URL).",
    )
    common.add_argument("--app", required=True, help="The app's id or its address.")
    common.add_argument("--json", dest="json_out", help="Also write the result to this file.")

    scan = sub.add_parser("scan", parents=[common], help="Start a scan and wait for it.")
    scan.add_argument("--checks", default="", help="Comma list, e.g. headers,tls,email_dns.")
    scan.add_argument("--fail-on", choices=list(FAIL_ON), default="critical")
    scan.add_argument("--wait", default="30m", help="How long to wait, e.g. 30m (default).")
    scan.add_argument(
        "--preview-url",
        default="",
        help="Scan a preview of --app at this address (e.g. a PR preview); --fail-on then "
        "counts issues the app itself doesn't have.",
    )

    issues = sub.add_parser("issues", parents=[common], help="List an app's open issues.")
    issues.add_argument("--severity", choices=list(SEVERITIES))
    return p


def run(
    argv: list[str],
    env: Mapping[str, str],
    *,
    http: httpx.Client | None = None,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    token = env.get("SECFLASH_TOKEN", "").strip()
    io = Io(token, out, err, sleep, clock)
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:  # argparse already printed why
        return OK if exc.code == 0 else ERROR
    try:
        if not token:
            raise Usage("Set SECFLASH_TOKEN to an MCP token (sfm_...) from SecFlash → MCP.")
        if not args.url:
            raise Usage("Give --url (SecFlash's address) or set SECFLASH_URL.")
        base = base_url(args.url)
        parts = urlsplit(base)
        if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1"):
            io.warn("Warning: plain http, so the token travels unencrypted. Use https.")
        endpoint = f"{base}/api/mcp"
        client = McpClient(endpoint, token, http) if http else McpClient(endpoint, token)
        client.initialize()
        app_id = resolve_app(client, args.app)
        if args.command == "issues":
            return _issues(client, io, app_id, args)
        return _scan(client, io, base, app_id, args)
    except Usage as exc:
        io.warn(f"secflash-cli: {exc}")
        return ERROR
    except McpError as exc:
        io.warn(f"secflash-cli: {exc}")
        if exc.denied:
            return DENIED
        return ERROR


def _start(
    client: McpClient, io: Io, args_in: dict[str, Any], deadline: float
) -> int | dict[str, Any]:
    """run_scan, waiting for an Ask first approval up to the deadline. The started scan, or an
    exit code."""
    told = False
    while True:
        started = client.call_ok("run_scan", args_in, may_wait=True)
        if isinstance(started, dict) and started.get("status") == "pending":
            # A preview address outside the app's patterns: SecFlash made it, but it waits.
            note = clean(started.get("note")) or "The preview waits for the owner's approval."
            io.warn(f"secflash-cli: {note}")
            return DENIED
        if not (isinstance(started, dict) and started.get("status") == "waiting_for_approval"):
            if not isinstance(started, dict) or "scan_id" not in started:
                raise McpError("SecFlash didn't say which scan it started.")
            return started
        if not told:
            io.say(
                f"run_scan is set to Ask first for this token: waiting for approval "
                f"{started.get('approval_id')} in SecFlash → MCP → Approvals."
            )
            told = True
        if io.clock() + POLL_S > deadline:
            io.warn(f"secflash-cli: Not approved in time. {ASK_FIRST_HELP}")
            return DENIED
        io.sleep(POLL_S)


def _scan(client: McpClient, io: Io, base: str, app_id: int, args: argparse.Namespace) -> int:
    wait = parse_wait(args.wait)
    deadline = io.clock() + wait
    checks = [c.strip() for c in args.checks.split(",") if c.strip()]
    call: dict[str, Any] = {"app_id": app_id}
    if checks:
        call["checks"] = checks
    preview = args.preview_url.strip()
    if preview:
        if "://" not in preview:
            raise Usage(f"--preview-url {preview!r}: give the full address (https://...).")
        call["preview_url"] = preview
    started = _start(client, io, call, deadline)
    if isinstance(started, int):
        return started
    scan_id = int(started["scan_id"])
    if preview:
        io.say(
            f"Preview app {started.get('preview_app_id')} of app {app_id}"
            + (" (reused)." if started.get("reused") else ".")
        )
    scanned_id = int(started.get("preview_app_id") or app_id)
    link = f"{base}/reports/{scan_id}"
    io.say(f"Started scan {scan_id} ({', '.join(started.get('checks') or checks)}).")
    hiccups = 0
    while True:
        try:
            scan = client.call_ok("get_scans", {"scan_id": scan_id})
            hiccups = 0
        except McpError as exc:
            # One dropped connection mustn't fail a build while the scan runs on.
            hiccups += 1
            if not exc.transient or hiccups > MAX_HICCUPS or io.clock() + POLL_S > deadline:
                raise
            io.warn(f"Note: {exc} Trying again.")
            io.sleep(POLL_S)
            continue
        if scan.get("status") in ENDED:
            break
        if io.clock() + POLL_S > deadline:
            io.warn(
                f"secflash-cli: Scan {scan_id} didn't finish within {args.wait} "
                f"(now {scan.get('status')}, {scan.get('progress') or 'no progress yet'}). "
                f"It keeps running in SecFlash: {link}"
            )
            _write(args.json_out, {"scan_id": scan_id, "status": scan.get("status"), "exit": 3})
            return TIMEOUT
        io.sleep(POLL_S)

    link = str(scan.get("report_url") or link)
    if scan["status"] != "done":
        io.warn(f"secflash-cli: Scan {scan_id} {scan['status']}. See {link}")
        _write(args.json_out, {"scan_id": scan_id, "status": scan["status"], "exit": 2})
        return ERROR
    open_now = _open_counts(client, io, scanned_id)
    new = list(scan.get("new_issues") or [])
    counts = {k: int((scan.get("new_issue_counts") or {}).get(k, 0)) for k in SEVERITIES}
    compare = scan.get("parent_compare") if preview else None
    if preview and not isinstance(compare, dict):
        io.warn(
            "secflash-cli: SecFlash didn't compare the preview with the app; is it older than "
            "this command?"
        )
        _write(args.json_out, {"scan_id": scan_id, "status": "done", "exit": 2})
        return ERROR
    vs_parent = (
        {k: int((compare.get("new_vs_parent_counts") or {}).get(k, 0)) for k in SEVERITIES}
        if isinstance(compare, dict)
        else None
    )
    gate = vs_parent if vs_parent is not None else counts
    blocking = sum(gate[k] for k in FAIL_ON[args.fail_on])
    code = FAILED if blocking else OK

    name = clean(scan.get("app_name")) or f"app {app_id}"
    io.say(f"SecFlash report for {name}, scan {scan_id}")
    scores = scan.get("scores") or {}
    shown = [
        f"{GROUP_NAMES.get(k, k)} {v}"
        for k, v in (scores.get("groups") or {}).items()
        if isinstance(v, int)
    ]
    if shown:
        overall = scores.get("overall")
        tail = f" · overall {overall}" if isinstance(overall, int) else ""
        io.say(f"Scores: {', '.join(shown)}{tail}")
    if scan.get("failed_checks"):
        io.say(f"Checks that failed: {', '.join(scan['failed_checks'])}")
    if open_now is not None:
        io.say("Open now: " + ", ".join(f"{open_now[k]} {k}" for k in SEVERITIES))
    io.say("New in this scan: " + ", ".join(f"{counts[k]} {k}" for k in SEVERITIES))
    shown_new = new
    if isinstance(compare, dict) and vs_parent is not None:
        parent_name = clean(compare.get("parent_name")) or f"app {app_id}"
        if not compare.get("parent_scanned"):
            io.say(f"{parent_name} has no finished report yet: every preview issue counts as new.")
        io.say(f"New versus {parent_name}: " + ", ".join(f"{vs_parent[k]} {k}" for k in SEVERITIES))
        shown_new = list(compare.get("new_vs_parent") or [])
    for i in shown_new:
        if i.get("severity") in ("critical", "medium"):
            place = f"  {where(i)}" if i.get("location") else ""
            io.say(f"  {i['severity']:<8} {clean(i.get('title'))}{place}")
    io.say(f"Report: {link}")
    than = " than the app" if vs_parent is not None else ""
    if code == FAILED:
        io.say(f"Failed: {blocking} new issue(s){than} at or above {args.fail_on}.")
    else:
        io.say(f"Passed: no new issues{than} at or above {args.fail_on}.")
    _write(
        args.json_out,
        {
            "scan_id": scan_id,
            "app_id": app_id,
            "app_name": scan.get("app_name"),
            "status": "done",
            "report_url": link,
            "scores": scores,
            "failed_checks": scan.get("failed_checks") or [],
            "open_counts": open_now,
            "new_issue_counts": counts,
            "new_issues": public(new),
            "fail_on": args.fail_on,
            "exit": code,
            **(
                {
                    "preview_app_id": scanned_id,
                    "preview_url": preview,
                    "new_vs_parent_counts": vs_parent,
                    "new_vs_parent": public(list(compare.get("new_vs_parent") or [])),
                    "parent_scanned": bool(compare.get("parent_scanned")),
                }
                if isinstance(compare, dict)
                else {}
            ),
        },
    )
    return code


def _open_counts(client: McpClient, io: Io, app_id: int) -> dict[str, int] | None:
    """Open issues per severity now, or None (with a note) when get_issues isn't allowed."""
    counts: dict[str, int] = {}
    for sev in SEVERITIES:
        res = client.call("get_issues", {"app_id": app_id, "severity": sev, "limit": 1})
        if not res.ok or not isinstance(res.data, dict) or "total" not in res.data:
            io.warn(f"Note: couldn't read the open issues ({res.text or 'no answer'}).")
            return None
        counts[sev] = int(res.data.get("total", 0))
    return counts


def _issues(client: McpClient, io: Io, app_id: int, args: argparse.Namespace) -> int:
    found: list[dict[str, Any]] = []
    offset: int | None = 0
    while offset is not None and len(found) < 1000:
        call: dict[str, Any] = {"app_id": app_id, "limit": 200, "offset": offset}
        if args.severity:
            call["severity"] = args.severity
        page = client.call_ok("get_issues", call)
        found += page.get("issues", [])
        offset = page.get("next_offset")
    io.say(f"{len(found)} open issue(s) for app {app_id}")
    for i in found:
        place = f"  {where(i)}" if i.get("location") else ""
        sev = clean(i.get("severity"))
        io.say(f"  {sev:<8} #{i.get('id')} {clean(i.get('title'))}{place}")
    _write(args.json_out, {"app_id": app_id, "issues": public(found)})
    return OK


def _write(path: str | None, payload: dict[str, Any]) -> None:
    if path:
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def dispatch(argv: list[str], env: Mapping[str, str]) -> int:
    """The safe-install commands (login, safe, setup, hook), else the CI commands above."""
    cmd, rest = (argv[0], argv[1:]) if argv else ("", [])
    if cmd == "login":
        return creds.run_login(rest, env, store=creds.system_store())
    if cmd == "safe":
        return safe.run_safe(rest, env, store=creds.system_store())
    if cmd == "setup":
        return setup_cmds.run_setup(rest, env)
    if cmd == "hook":
        return hooks.run_hook(rest, env, store=creds.system_store())
    return run(argv, env)


def main() -> None:
    sys.exit(dispatch(sys.argv[1:], os.environ))
