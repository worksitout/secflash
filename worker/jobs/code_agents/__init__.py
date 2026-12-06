"""AI agent config files, part of the code scan: reads the MCP server lists agents take from the
repo (.mcp.json, .cursor/mcp.json, .vscode/mcp.json and the like, see config.py) for a key or
token written in the file, a server started with no fixed version, and a server reached over
plain http (SF-SEC-718 to 720). Look-only in the strictest sense: the files are read as text,
nothing in them is started and no address in them is contacted, so no MCP server is ever asked
for its tool list. One issue per kind per file, lines in the evidence. A key's value is never
stored, only where it sits (gitleaks' rule id, or the name of the setting). A file that can't be
read keeps its old issues open.
Uses: worker.jobs.code_agents.{config,checks}, worker.jobs.security.gitleaks (its rules),
worker.jobs.repo_scan (file caps), core.codes, core.findings, core.repo_scope.
Used by: worker.jobs.code_scan.
"""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.codes import resolve
from core.codes.repo_agents import PREFIX
from core.findings import Category, FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.code_agents import checks
from worker.jobs.code_agents.config import Server, is_agent_config, parse
from worker.jobs.repo_scan import SKIP_DIRS, read_small, storable
from worker.jobs.security import gitleaks

MAX_FILES = 50
MAX_LINES = 20
MAX_LISTED = 20
SECRET, UNPINNED, HTTP = "secret", "unpinned", "http"
SUMMARY = {
    SECRET: "A key or token is written into this file as plain text: {what}. Known kinds of key "
    "are also reported on their own by the secrets check.",
    UNPINNED: "Started with no exact version, so each start runs whatever the registry serves "
    "that day: {what}.",
    HTTP: "Reached over plain http, so what the agent sends and gets back can be read or "
    "changed on the way: {what}.",
}
PASSED = {
    SECRET: "No keys written in agent config files",
    UNPINNED: "MCP servers in agent config files start from fixed versions",
    HTTP: "No MCP server in agent config files is reached over plain http",
}


@dataclass
class Place:
    line: int  # 1-based; 0 when the value couldn't be found in the text
    what: str  # "server github: env GITHUB_TOKEN"; never a value


@dataclass
class AgentScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""  # what happened, for the scanners list
    unread: set[str] = field(default_factory=set)  # config files left out or not readable

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open agent config issue this scan didn't report must stay open."""
        return check_id.startswith(PREFIX) and (evidence or {}).get("file") in self.unread


def find_files(root: Path, include: list[str], exclude: list[str]) -> list[str]:
    """Agent config files in scope, repo-relative. Symlinked folders are never followed."""
    out = []
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            rel = (Path(folder) / name).relative_to(root).as_posix()
            if is_agent_config(rel) and storable(rel) and path_in_scope(rel, include, exclude):
                out.append(rel)
    return out


def _line(text: str, value: str) -> int:
    """The line a value sits on, found as the file writes it (JSON-escaped or plain)."""
    for needle in (json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1], value):
        at = text.find(needle)
        if at >= 0:
            return text.count("\n", 0, at) + 1
    return 0


def look(text: str, servers: list[Server]) -> dict[str, list[Place]]:
    """What the three checks find in one file, by kind."""
    out: dict[str, list[Place]] = {SECRET: [], UNPINNED: [], HTTP: []}
    # gitleaks' rules by line; a key that is public by design is no finding here.
    rules = {h["line"]: h["rule"] for h in gitleaks.scan_text(text) if not h["public"]}
    for server in servers:
        for where, value in checks.literal_secrets(server):
            line = _line(text, value)
            rule = rules.pop(line, "")  # the same key, seen both ways: one place
            what = f"server {server.name}: {where}" + (f" ({rule})" if rule else "")
            out[SECRET].append(Place(line, what))
        package = checks.unpinned(server)
        if package:
            out[UNPINNED].append(Place(_line(text, package), f"server {server.name}: {package}"))
        for host, address in checks.plain_http(server):
            out[HTTP].append(Place(_line(text, address), f"server {server.name}: {host}"))
    out[SECRET] += [Place(line, f"line {line}: {rule}") for line, rule in sorted(rules.items())]
    return out


def _finding(kind: str, file: str, places: list[Place], repo: str, sha: str) -> FindingIn:
    check_id = PREFIX + kind
    code = resolve(check_id, "code")
    lines = sorted({p.line for p in places if p.line})
    first = lines[0] if lines else 0
    what = list(dict.fromkeys(p.what for p in places))
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=Severity.medium,
        title=f"{code.name}: {file}" + (f" ({len(what)} places)" if len(what) > 1 else ""),
        # The line numbers live in the evidence, so the issue keeps its identity when lines move.
        location=f"{repo}/{file}#{kind}",
        summary=SUMMARY[kind].format(what="; ".join(what[:MAX_LISTED])),
        evidence={
            "file": file,
            "line": first or None,
            "lines": lines[:MAX_LINES],
            "places": len(what),
            "found": what[:MAX_LISTED],
            "commit": sha[:12],
            "link": f"{blob}#L{first}" if first else blob,
        },
        fix=" ".join(code.preset.steps) if code.preset else "",
    )


def scan(root: Path, repo: str, sha: str, include: list[str], exclude: list[str]) -> AgentScan:
    """Read the repo's agent config files. A file over the caps, behind a symlink or not valid
    JSON or TOML counts as not read: its old issues stay open and nothing is passed."""
    out = AgentScan()
    files = find_files(root, include, exclude)
    read = 0
    found: set[str] = set()
    for rel in files:
        text = read_small(root / rel) if read < MAX_FILES else None
        servers = parse(rel, text) if text is not None else None
        if text is None or servers is None:
            out.unread.add(rel)
            continue
        if not servers:
            continue  # a settings file with no MCP servers in it
        read += 1
        for kind, places in look(text, servers).items():
            if places:
                out.findings.append(_finding(kind, rel, places, repo, sha))
                found.add(kind)
    if read and not out.unread:
        out.findings += [
            FindingIn(
                check_id=PREFIX + kind,
                category=Category.code,
                severity=Severity.ok,
                title=title,
                location=repo,
            )
            for kind, title in PASSED.items()
            if kind not in found
        ]
    if not files:
        out.status = "no agent config files"
    else:
        skipped = f", {len(out.unread)} not readable" if out.unread else ""
        problems = sum(f.severity != Severity.ok for f in out.findings)
        out.status = f"ran: {read} file{'s' if read != 1 else ''}{skipped}, {problems} found"
    return out
