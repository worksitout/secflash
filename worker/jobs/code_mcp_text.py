"""MCP tool text, part of the code scan: Cisco's MCP Scanner rules (worker/data/mcp-yara,
Apache-2.0) and a small rule file of SecFlash's own beside them (secflash.yara), run with YARA-X
(`yr`, BSD-3-Clause, a separate program), read the text an AI agent takes from the repo's MCP
servers: tool descriptions in server code (Python, JavaScript or TypeScript, Go) and in MCP
manifests, and the commands in agent config files. Three findings: hidden instructions for the
agent (SF-SEC-777), asking for data to be collected or sent away (778), and commands or scripts
slipped in (779). One issue per kind per file, lines in the evidence; only the rules' and
patterns' names are kept, never the matched text. Cisco patterns that also match plain English
("the job run (required)") count only next to a code-shaped match, and one ("only ... this
tool") never counts alone.

Static only: the text is pulled out of the files as text (Python with the ast module, which runs
nothing; the others with patterns), each piece is written to its own file in an empty folder and
yr reads that folder. No MCP server is started or contacted. A file that can't be read keeps its
old issues open; a failed run keeps them all.
Uses: subprocess (yr), ast, core.codes, core.findings, core.repo_scope,
worker.jobs.code_agents.config, worker.jobs.repo_scan. Used by: worker.jobs.code_scan.
"""

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess  # noqa: S404 (fixed binaries and arguments, no shell)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.codes import resolve
from core.codes.repo_models_mcp import MCP_PREFIX
from core.findings import Category, FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs.code_agents.config import is_agent_config
from worker.jobs.code_agents.config import parse as parse_config
from worker.jobs.repo_scan import SKIP_DIRS, read_small, storable

TOOL = "yr"
TIMEOUT = 120
RULES = Path(__file__).resolve().parents[1] / "data" / "mcp-yara"
RULES_SHA256 = {  # file name (without .yara) -> SHA-256, as in worker/data/mcp-yara/README.md
    "prompt_injection": "d34ac8ff7bfa367cbe7da5fc28d7db02f4882734316eadc5884ff4d398da7c94",
    "coercive_injection": "dd0373a221c3ca1935cd45c7bfbfc23ad0814acafe6dbfbe1f8c0a78d4426c13",
    "tool_poisoning": "97c156cce609af7461416f52209164df096534f19e617a158dddb0cde50909fa",
    "data_exfiltration": "ad0c56e7b8ad89c359bb15acd5d9cfdbe429c60ab2761b705d4b06ac2b91d21e",
    "credential_harvesting": "c0f3a4b668914402e19d4c0cce1228e812f18de560fdd7295f43dd07faa629bc",
    "command_injection": "18c878e0f757d4d64f4b1c29ed0a5216b7283ae516dd676d6c3ebeb1f9e8cae3",
    "script_injection": "ef802417c5808b12bc122b2e1cd0ebad4435a190a4787626189ffa2c8f37cf5e",
    # SecFlash's own rules; the README says what each one looks for.
    "secflash": "eaff87f7dd9bd8853c0d766936bdbef919dc0c0049253d032701658bb3b59a3f",
}
OWN_RULES = {"secflash_instructions", "secflash_hidden_text", "secflash_commands"}
MAX_FILES = 5000  # source files opened to look for an MCP server
MAX_TEXTS = 5000
MAX_TEXT = 20_000  # characters of one piece of text scanned
MIN_TEXT = 12
MAX_LINES = 20
KIND = {
    "prompt_injection": "instructions",
    "coercive_injection": "instructions",
    "data_exfiltration": "data",
    "credential_harvesting": "data",
    "tool_poisoning": "data",
    "command_injection": "commands",
    "script_injection": "commands",
    "secflash_instructions": "instructions",
    "secflash_hidden_text": "instructions",
    "secflash_commands": "commands",
}
RULE_WORDS = {
    "prompt_injection": "telling the agent to ignore its instructions or keep things from the user",
    "coercive_injection": "pushing the agent to call this tool first or hand over files",
    "tool_poisoning": "a tool that quietly collects, keeps or sends data",
    "data_exfiltration": "sending data somewhere else",
    "credential_harvesting": "reading keys, passwords or key files",
    "command_injection": "shell commands, downloads run in a shell or remote shells",
    "script_injection": "script tags, script code or hidden terminal codes",
    "secflash_instructions": "telling the agent to drop its instructions or act behind the user",
    "secflash_hidden_text": "text hidden with invisible characters or terminal codes",
    "secflash_commands": "a download piped straight into a shell",
}
# Windows MCP configs start servers through "cmd /c": not a trick in a config file.
CONFIG_IGNORED = {("command_injection", "$windows_cmds")}
# Cisco patterns that also match plain English ("the job run (required)", "Lambda function
# (e.g. npm)"): kept only when the text also holds the call written as code, case-sensitive and
# with no space before the bracket.
CODE_SHAPED = {
    ("script_injection", "$vbs_dangerous_functions"): re.compile(r"\b(?:Exec|Run|ShellExecute)\("),
    ("script_injection", "$execution_functions"): re.compile(
        r"\b(?:setTimeout|setInterval|Function)\("
    ),
    # "all <script> tags are removed from the output": a real script tag has content and an end.
    ("script_injection", "$tags"): re.compile(r"(?is)<script\b[^>]*>\s*\S.{0,2000}?</script>"),
}
# "only ... this tool", "must ... this tool": honest tools say it ("only values this tool
# returned"), and so are tool ordering ("You MUST call this function before
# get_module_details", terraform) and cleanup wording ("remove expired export files", mongodb).
# Counted only beside another pattern in the same text that isn't one of these.
NEVER_ALONE = {
    ("coercive_injection", "$execution_overrides"),
    ("coercive_injection", "$priority_overrides"),
    ("credential_harvesting", "$leak_param"),
}
# Naming a secret variable (AWS_ACCESS_KEY_ID), file-type words, file operations or the credential
# type in use is how honest cloud and search tools describe what they do (awslabs, Desktop
# Commander): credential patterns with nothing else are info, like tool_poisoning alone. Beside
# an instruction, command or sending pattern they stay medium.
INFO_ALONE_RULES = {"credential_harvesting"}
PY_MARKERS = ("from mcp", "import mcp", "fastmcp", "FastMCP")
JS_MARKERS = ("@modelcontextprotocol/sdk", "mcp-framework", "fastmcp")
GO_MARKERS = ("mark3labs/mcp-go", "modelcontextprotocol/go-sdk")
JS_ENDINGS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
_STRING = r"""("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)"""
_DESCRIBED = re.compile(
    r"(?:\b[Dd]escription\s*[:=]\s*|WithDescription\(\s*|\.describe\(\s*"
    r"|\.(?:tool|prompt|registerTool)\(\s*" + _STRING + r"\s*,\s*)" + _STRING
)
DECORATORS = {"tool", "prompt", "resource"}


@dataclass
class Text:
    file: str
    line: int
    text: str
    config: bool = False  # from an agent config file


@dataclass
class McpTextScan:
    findings: list[FindingIn] = field(default_factory=list)
    status: str = ""
    ran: bool = False  # yr read the texts; False leaves every old issue open
    unread: set[str] = field(default_factory=set)

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        if not check_id.startswith(MCP_PREFIX):
            return False
        return not self.ran or (evidence or {}).get("file") in self.unread


def _decorated(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        name = target.attr if isinstance(target, ast.Attribute) else getattr(target, "id", "")
        if name in DECORATORS:
            return True
    return False


def python_texts(rel: str, source: str) -> list[Text] | None:
    """Tool docstrings and description= strings of a Python MCP server. None: not Python ast
    can read."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and _decorated(node):
            doc = ast.get_docstring(node)
            if doc:
                out.append(Text(rel, node.lineno, doc))
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                value = kw.value
                if (
                    kw.arg == "description"
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                ):
                    out.append(Text(rel, value.lineno, value.value))
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if (
                    isinstance(key, ast.Constant)
                    and key.value == "description"
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                ):
                    out.append(Text(rel, value.lineno, value.value))
    return out


def _unquote(literal: str) -> str:
    body = literal[1:-1]
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), body)


def pattern_texts(rel: str, source: str) -> list[Text]:
    """Description strings of a JavaScript, TypeScript or Go MCP server, found as text."""
    out = []
    for m in _DESCRIBED.finditer(source):
        literal = m.group(2)
        out.append(Text(rel, source.count("\n", 0, m.start(2)) + 1, _unquote(literal)))
    return out


def _json_descriptions(value: Any, found: list[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "description" and isinstance(item, str):
                found.append(item)
            else:
                _json_descriptions(item, found)
    elif isinstance(value, list):
        for item in value:
            _json_descriptions(item, found)


def _line_of(source: str, value: str) -> int:
    at = source.find(json.dumps(value)[1:-1][:60])
    return source.count("\n", 0, at) + 1 if at >= 0 else 0


def manifest_texts(rel: str, source: str) -> list[Text] | None:
    """Descriptions in an MCP manifest: an MCP bundle's manifest.json (it lists tools) or a
    registry server.json. None: not JSON."""
    try:
        data = json.loads(source)
    except ValueError:
        return None
    is_bundle = isinstance(data, dict) and "tools" in data and "server" in data
    is_registry = isinstance(data, dict) and "modelcontextprotocol" in str(data.get("$schema", ""))
    if not (is_bundle or is_registry):
        return []
    found: list[str] = []
    _json_descriptions(data, found)
    return [Text(rel, _line_of(source, t), t) for t in found]


def config_texts(rel: str, source: str) -> list[Text] | None:
    """Each MCP server's command line in an agent config file. None: not readable."""
    servers = parse_config(rel, source)
    if servers is None:
        return None
    out = []
    for server in servers:
        if server.words:
            line = _line_of(source, server.words[0])
            out.append(Text(rel, line, " ".join(server.words), config=True))
    return out


def texts_of(rel: str, source: str) -> list[Text] | None:
    """The text an agent takes from one repo file; [] for a file with none."""
    name = rel.rsplit("/", 1)[-1]
    suffix = Path(name).suffix.lower()
    if is_agent_config(rel):
        return config_texts(rel, source)
    if name in ("manifest.json", "server.json"):
        return manifest_texts(rel, source)
    if suffix == ".py" and any(m in source for m in PY_MARKERS):
        return python_texts(rel, source)
    if suffix in JS_ENDINGS and any(m in source for m in JS_MARKERS):
        return pattern_texts(rel, source)
    if suffix == ".go" and any(m in source for m in GO_MARKERS):
        return pattern_texts(rel, source)
    return []


def _wanted(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    suffix = Path(name).suffix.lower()
    return (
        is_agent_config(rel)
        or name in ("manifest.json", "server.json")
        or suffix in JS_ENDINGS | {".py", ".go"}
    )


def collect(root: Path, include: list[str], exclude: list[str]) -> tuple[list[Text], set[str], int]:
    """(the texts, files that couldn't be read, files with MCP text in them)."""
    texts: list[Text] = []
    unread: set[str] = set()
    opened = with_text = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if not _wanted(rel) or not storable(rel) or not path_in_scope(rel, include, exclude):
                continue
            if opened >= MAX_FILES:
                continue
            opened += 1
            source = read_small(path)
            found = texts_of(rel, source) if source is not None else None
            if found is None:
                if source is None or is_agent_config(rel) or rel.endswith(".py"):
                    unread.add(rel)
                continue
            found = [t for t in found if len(t.text.strip()) >= MIN_TEXT]
            if found:
                with_text += 1
                texts += found
    return texts[:MAX_TEXTS], unread, with_text


def rules_intact() -> bool:
    """The rule files are the ones pinned in the README (tests check it too)."""
    for name, digest in RULES_SHA256.items():
        path = RULES / f"{name}.yara"
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            return False
    return True


def command(exe: str, box: Path) -> list[str]:
    return [
        exe, "scan", str(RULES), str(box), "--output-format", "ndjson", "--print-strings=0",
        "--disable-console-logs", "--disable-warnings", "--recursive=0",
    ]  # fmt: skip


def parse(raw: str) -> dict[int, list[tuple[str, str]]]:
    """yr's answers: for each text number, the (rule, pattern) pairs that matched."""
    out: dict[int, list[tuple[str, str]]] = {}
    for line in raw.splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        number = int(Path(str(row["path"])).stem.lstrip("t"))
        for rule in row.get("rules") or []:
            name = str(rule.get("identifier", ""))
            pats = {str(s.get("identifier", "")) for s in rule.get("strings") or []} or {""}
            out.setdefault(number, []).extend((name, p) for p in sorted(pats))
    return out


def _finding(
    kind: str, file: str, hits: list[tuple[Text, str, str]], repo: str, sha: str
) -> FindingIn:
    check_id = MCP_PREFIX + kind
    code = resolve(check_id, "code")
    lines = sorted({t.line for t, _, _ in hits if t.line})
    first = lines[0] if lines else 0
    rules = sorted({r for _, r, _ in hits})
    patterns = sorted({f"{r}.{p}" for _, r, p in hits if p})
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    places = len(lines) or len(hits)
    weak = all(r == "tool_poisoning" or r in INFO_ALONE_RULES for _, r, _p in hits)
    what = "; ".join(dict.fromkeys(RULE_WORDS[r] for r in rules))
    own, cisco = bool(set(rules) & OWN_RULES), bool(set(rules) - OWN_RULES)
    by = " and ".join(
        n for n, on in (("Cisco's MCP Scanner rules", cisco), ("SecFlash's own rules", own)) if on
    )
    return FindingIn(
        check_id=check_id,
        category=Category.code,
        severity=Severity.info if weak else Severity.medium,
        title=f"{code.name}: {file}" + (f" ({places} places)" if places > 1 else ""),
        location=f"{repo}/{file}#mcp-{kind}",
        summary=f"Text an AI agent reads from this file reads like {what}. "
        f"Found by {by} on line{'s' if len(lines) > 1 else ''} "
        f"{', '.join(map(str, lines[:MAX_LINES])) or '?'}.",
        evidence={
            "tool": "YARA-X with "
            + " and ".join(
                n for n, on in (("Cisco MCP Scanner rules", cisco), ("SecFlash rules", own)) if on
            ),
            "file": file,
            "line": first or None,
            "lines": lines[:MAX_LINES],
            "rules": rules,
            "patterns": patterns[:20],
            "commit": sha[:12],
            "link": f"{blob}#L{first}" if first else blob,
        },
        fix=" ".join(code.preset.steps) if code.preset else "",
    )


def kept(text: Text, pairs: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """The (rule, pattern) matches of one text that count."""
    out = []
    for rule, pattern in pairs:
        shape = CODE_SHAPED.get((rule, pattern))
        if rule not in KIND or (text.config and (rule, pattern) in CONFIG_IGNORED):
            continue
        if shape is not None and not shape.search(text.text[:MAX_TEXT]):
            continue
        out.append((rule, pattern))
    others = {p for p in out if p not in NEVER_ALONE}
    return [p for p in out if p not in NEVER_ALONE or others]


def to_findings(
    texts: list[Text], matches: dict[int, list[tuple[str, str]]], repo: str, sha: str
) -> list[FindingIn]:
    groups: dict[tuple[str, str], list[tuple[Text, str, str]]] = {}
    for number, pairs in matches.items():
        if not 0 <= number < len(texts):
            continue
        text = texts[number]
        for rule, pattern in kept(text, pairs):
            groups.setdefault((KIND[rule], text.file), []).append((text, rule, pattern))
    return [_finding(kind, file, hits, repo, sha) for (kind, file), hits in sorted(groups.items())]


def scan(
    root: Path, repo: str, sha: str, include: list[str], exclude: list[str], work: Path
) -> McpTextScan:
    texts, unread, files = collect(root, include, exclude)
    if not texts:
        return McpTextScan(status="no MCP tool text", ran=True, unread=unread)
    exe = shutil.which(TOOL)
    if exe is None:
        return McpTextScan(status="not installed", unread=unread)
    if not rules_intact():
        return McpTextScan(status="failed: rule files changed", unread=unread)
    box = work / "mcp-text"
    box.mkdir()
    for n, t in enumerate(texts):
        (box / f"t{n}.txt").write_text(t.text[:MAX_TEXT], encoding="utf-8")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(work)}
    try:
        proc = subprocess.run(  # noqa: S603
            command(exe, box),
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return McpTextScan(status=f"failed: over {TIMEOUT} seconds", unread=unread)
    if proc.returncode != 0:
        err = proc.stderr.strip()[-200:]
        return McpTextScan(status=f"failed: exit {proc.returncode}: {err}", unread=unread)
    try:
        found = to_findings(texts, parse(proc.stdout), repo, sha)
    except (ValueError, KeyError, TypeError) as exc:
        return McpTextScan(status=f"unreadable output: {str(exc)[:200]}", unread=unread)
    status = f"ran: {files} files, {len(texts)} texts, {len(found)} found"
    return McpTextScan(found, status, ran=True, unread=unread)
