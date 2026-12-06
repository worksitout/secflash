"""AI bill of materials, part of the code scan: the AI SDKs, models, agent frameworks, agent tools
and MCP servers a repo uses, for the AI tab of Inventory. Our own small reader, not Agentic Radar
(a Python install with per-framework extras that pull in whole agent stacks, and Python only):
packages and versions come from the scan's SBOM, use from the imports in the code, models from
model ids written as strings (or a *MODEL* setting read from the environment), tools from how
each framework declares one (worker.jobs.code_ai.tools), MCP servers from the agent config files
(worker.jobs.code_agents.config). Files are read as text; nothing is run or contacted.
One issue kind: an agent tool that fetches an address straight from its own input (SF-SEC-775).
Uses: worker.jobs.code_ai.{catalogue,tools}, worker.jobs.code_agents, worker.jobs.threats.inventory
(items_from_sbom), worker.jobs.repo_scan (file rules), core.codes, core.findings, core.repo_scope.
Used by: worker.jobs.code_scan, tests.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from core.codes import resolve
from core.codes.repo_agents import PREFIX
from core.findings import Category, FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.code_agents import find_files
from worker.jobs.code_agents.config import Server, parse
from worker.jobs.code_ai import catalogue, tools
from worker.jobs.repo_scan import MAX_FILE_BYTES, SKIP_DIRS, read_small, storable
from worker.jobs.threats.inventory import items_from_sbom

TOOL_FETCH = PREFIX + "tool_fetch"
MAX_FILES = 5000
MAX_ROWS = 200  # per section
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts")
PY = (".py",)
# A Python module name too common to mean the package unless the lockfile lists it.
AMBIGUOUS = {"agents"}
_JS_IMPORT = re.compile(
    r"""(?:\bfrom\s+|\brequire\(\s*|\bimport\(\s*|^\s*import\s+)['"]([^'"\s]+)['"]""", re.M
)
_PY_IMPORT = re.compile(
    r"^\s*(?:from\s+([\w.]+)\s+import\b|import\s+([\w.]+(?:\s*,\s*[\w.]+)*))", re.M
)
_AGENT_NAME = re.compile(
    r"""\bnew\s+Agent\s*\(\s*\{[^}]{0,300}?\bname\s*:\s*['"`]([\w .-]{1,60})['"`]"""
    r"""|\bAgent\s*\(\s*(?:name|role)\s*=\s*['"]([\w .-]{1,60})['"]""",
    re.S,
)
_RUNNERS = {"npx", "bunx", "uvx", "pipx", "pnpm", "yarn", "docker", "deno"}
_SKIP_WORDS = {"-y", "--yes", "run", "dlx", "exec", "-i", "--rm", "--quiet", "-q"}


@dataclass
class AiScan:
    data: dict[str, Any] | None = None
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""
    capped: bool = False

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """A tool issue this scan didn't see stays open when some files weren't read."""
        return check_id == TOOL_FETCH and self.capped


def _versions(sbom: dict[str, Any] | None) -> dict[catalogue.Package, tuple[str, str]]:
    """Each AI package the lockfiles list: its package name and version."""
    out: dict[catalogue.Package, tuple[str, str]] = {}
    for item in items_from_sbom(sbom) if sbom else []:
        found = catalogue.by_package(item.ecosystem, item.name)
        if found and found not in out:
            out[found] = (item.name, item.version)
    return out


def _imports(text: str, python: bool, listed: set[catalogue.Package]) -> set[catalogue.Package]:
    found: set[catalogue.Package] = set()
    if python:
        for m in _PY_IMPORT.finditer(text):
            names = [m.group(1)] if m.group(1) else re.split(r"\s*,\s*", m.group(2))
            for module in names:
                pkg = catalogue.by_module(module.strip())
                if pkg and (module.split(".")[0] not in AMBIGUOUS or pkg in listed):
                    found.add(pkg)
        return found
    for m in _JS_IMPORT.finditer(text):
        pkg = catalogue.NPM.get(catalogue.npm_root(m.group(1)))
        if pkg:
            found.add(pkg)
    return found


def _source_files(root: Path, skip: list[str]) -> tuple[list[str], bool]:
    out: list[str] = []
    capped = False
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            if not name.endswith(JS + PY) or name.endswith((".min.js", ".d.ts")):
                continue
            rel = (Path(folder) / name).relative_to(root).as_posix()
            if not storable(rel) or not path_in_scope(rel, [], skip):
                continue
            if len(out) >= MAX_FILES:
                capped = True
                continue
            out.append(rel)
    return out, capped


# A model name used as a key for a number ("openai:gpt-4.1": 1047576): a table of context sizes or
# prices that names models the app knows of, not ones it calls.
_NUMBER_TABLE = re.compile(r"\s*:\s*[\d_.]+\s*[,}\n]")


def _model(
    into: dict[str, dict[str, Any]],
    name: str,
    maker: str,
    use: str,
    rel: str,
    text: str,
    match: re.Match[str],
    env: bool = False,
) -> None:
    """Keeps a model's first place only."""
    line = text.count(chr(10), 0, match.start()) + 1
    into.setdefault(
        name, {"name": name, "maker": maker, "use": use, "file": rel, "line": line, "env": env}
    )


def mcp_package(server: Server) -> tuple[str, str]:
    """(package, version) a server is started from, "latest" when no version is given; the
    host for a server reached by address; ("", "") for a local command."""
    words = list(server.words)
    for i, word in enumerate(words):
        if os.path.basename(word).lower().removesuffix(".cmd").removesuffix(".exe") in _RUNNERS:
            rest = [w for w in words[i + 1 :] if w not in _SKIP_WORDS and not w.startswith("-")]
            if rest:
                spec = rest[0]
                if "==" in spec:
                    name, version = spec.split("==", 1)
                    return name, version
                at = spec.rfind("@")
                if at > 0:
                    return spec[:at], spec[at + 1 :] or "latest"
                return spec, "latest"
    for url in server.urls:
        host = urlsplit(url).hostname
        if host:
            return host, ""
    return "", ""


def _mcp_servers(root: Path, include: list[str], exclude: list[str]) -> list[dict[str, str]]:
    out = []
    for rel in find_files(root, include, exclude):
        text = read_small(root / rel)
        for server in (parse(rel, text) or []) if text is not None else []:
            package, version = mcp_package(server)
            out.append({"name": server.name[:80], "package": package[:120], "version": version[:40],
                        "file": rel})  # fmt: skip
    return out[:MAX_ROWS]


def _finding(file: str, tool: tools.Tool, repo: str, sha: str) -> FindingIn:
    code = resolve(TOOL_FETCH, "code")
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    return FindingIn(
        check_id=TOOL_FETCH,
        category=Category.code,
        severity=Severity.medium,
        title=f"{code.name}: {tool.name}",
        location=f"{repo}/{file}#tool-fetch:{tool.name}",
        summary=f"The agent tool {tool.name} fetches an address it takes as input, so the model "
        "picks where the request goes. A prompt or a page it reads can point it at your own "
        "network or at a site that collects what it sends.",
        evidence={
            "file": file,
            "line": tool.line,
            "tool": tool.name,
            "commit": sha[:12],
            "link": f"{blob}#L{tool.line}",
        },
        fix=" ".join(code.preset.steps) if code.preset else "",
    )


def scan(
    root: Path,
    repo: str,
    sha: str,
    include: list[str],
    skip: list[str],
    exclude: list[str],
    sbom: dict[str, Any] | None,
) -> AiScan:
    """skip: what the finding readers leave out (scope plus development files); the MCP config
    files are read with the plain scope, like worker.jobs.code_agents."""
    out = AiScan()
    listed = _versions(sbom)
    used: dict[catalogue.Package, list[str]] = {}
    models: dict[str, dict[str, Any]] = {}
    found_tools: list[dict[str, Any]] = []
    agents: dict[catalogue.Package, list[str]] = {}
    files, out.capped = _source_files(root, skip)
    for rel in files:
        if not path_in_scope(rel, include, skip):
            continue
        text = read_small(root / rel)
        if text is None or len(text) > MAX_FILE_BYTES:
            continue
        python = rel.endswith(PY)
        imported = _imports(text, python, set(listed))
        for pkg in imported:
            used.setdefault(pkg, []).append(rel)

        for m in catalogue.MODEL_RE.finditer(text):
            if _NUMBER_TABLE.match(text, m.end()):
                continue
            name = m.group(1)
            _model(models, name, catalogue.model_maker(m), catalogue.model_use(name), rel, text, m)
        if not imported:
            continue
        for m in catalogue.SHORT_RE.finditer(text):
            if not _NUMBER_TABLE.match(text, m.end()):
                _model(models, m.group(1), "OpenAI", "chat", rel, text, m)
        for m in catalogue.ENV_MODEL_RE.finditer(text):
            var = next(g for g in m.groups() if g)
            name = f"process.env.{var}" if not python else f'os.environ["{var}"]'
            _model(models, name, "", "", rel, text, m, env=True)
        for tool in tools.find(text, python):
            found_tools.append(
                {"name": tool.name[:80], "what": tool.what, "tags": tool.tags, "file": rel,
                 "line": tool.line}
            )  # fmt: skip
            if tool.fetches_input:
                out.findings.append(_finding(rel, tool, repo, sha))
        frameworks = [p for p in imported if p.kind == catalogue.FRAMEWORK]
        for m in _AGENT_NAME.finditer(text):
            for pkg in frameworks[:1]:
                agents.setdefault(pkg, []).append(next(g for g in m.groups() if g).strip())

    def row(pkg: catalogue.Package) -> dict[str, Any]:
        where = used[pkg]
        # Not in a lockfile: named as the files that import it would install it, no version.
        names = pkg.pypi + pkg.npm if where[0].endswith(PY) else pkg.npm + pkg.pypi
        package, version = listed.get(pkg) or ((names or ("",))[0], "")
        return {
            "label": pkg.label,
            "maker": pkg.maker,
            "package": package,
            "version": version,
            "files": len(where),
            "file": where[0],
            "agents": sorted(set(agents.get(pkg, [])))[:20],
        }

    in_use = sorted(used, key=lambda p: p.label.lower())
    mcp = _mcp_servers(root, include, exclude)
    data: dict[str, Any] = {
        "sdks": [row(p) for p in in_use if p.kind == catalogue.SDK][:MAX_ROWS],
        "frameworks": [row(p) for p in in_use if p.kind == catalogue.FRAMEWORK][:MAX_ROWS],
        "models": sorted(models.values(), key=lambda m: (m["env"], m["file"], m["line"]))[
            :MAX_ROWS
        ],
        "tools": found_tools[:MAX_ROWS],
        "mcp": mcp,
        "files_read": len(files),
        "capped": out.capped,
    }
    total = sum(len(data[k]) for k in ("sdks", "frameworks", "models", "tools", "mcp"))
    out.data = data
    if found_tools and not out.findings and not out.capped:
        out.findings.append(
            FindingIn(
                check_id=TOOL_FETCH,
                category=Category.code,
                severity=Severity.ok,
                title="No agent tool fetches an address it takes as input",
                location=repo,
            )
        )
    out.status = f"ran: {total} AI items in {len(files)} files" + (
        f" (stopped at {MAX_FILES} files)" if out.capped else ""
    )
    return out
