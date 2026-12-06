"""Reads a GitHub workflow file's own text to judge three of zizmor's results: whether a
`${{ }}` expression expands only values nobody outside controls (secrets, variables, the
workflow's own constants), whether a workflow on a risky trigger ever touches a pull request's
code or text, and whether an install command installs the project's own locked packages.
Text and YAML only (safe loading): nothing from the repo runs.
Uses: re, worker.jobs.yaml_load (PyYAML, safe loading).
Used by: worker.jobs.code_workflows, tests/test_fp_setup_workflows.py.
"""

import re
from functools import lru_cache
from typing import Any

import yaml

from worker.jobs import yaml_load

NO_CODE, HANDS_OFF, RUNS_CODE = "no code", "hands off", "runs code"
SAFE, OUTSIDER, UNTRACED = "safe", "outsider", "untraced"
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_QUOTED = re.compile(r"'(?:[^']|'')*'")
_WORD = re.compile(r"(?<![\w.'-])([A-Za-z_][\w-]*(?:\.[\w*-]+)*)(\s*\()?")
_LITERALS = frozenset({"true", "false", "null"})
_FUNCTIONS = frozenset(
    {"contains", "startswith", "endswith", "format", "join", "tojson", "fromjson", "hashfiles"}
    | {"success", "always", "cancelled", "failure"}
)
# Values of the github context that are set by GitHub or the repo, never by an outsider's text.
_GITHUB_SAFE = frozenset(
    {
        "sha",
        "repository",
        "repository_id",
        "repository_owner",
        "repository_owner_id",
        "run_id",
        "run_number",
        "run_attempt",
        "workflow",
        "workflow_sha",
        "job",
        "action",
        "event_name",
        "server_url",
        "api_url",
        "graphql_url",
        "workspace",
        "token",
    }
)
# Parts of an event that are numbers, ids or fixed words.
_EVENT_SAFE = re.compile(
    r"\.(?:number|id|node_id|sha|login|fork|draft|merged|action|author_association)$"
)
_FETCHES_CODE = re.compile(
    r"\bgit\s+(?:clone|fetch|checkout|pull)\b|\bgh\s+pr\s+(?:checkout|diff)\b"
    r"|\bgh\s+run\s+download\b|\bdownloadArtifact\b|\blistWorkflowRunArtifacts\b"
)
_STARTS_WORKFLOW = re.compile(
    r"createWorkflowDispatch|createDispatchEvent|repository_dispatch|workflow_dispatch"
    r"|\bgh\s+workflow\s+run\b|/dispatches\b"
)
_RUNTIME_ENV = "GITHUB_ENV"


@lru_cache(maxsize=64)
def load(text: str) -> dict[str, Any] | None:
    """The workflow as data (never changed by a caller); None when it isn't YAML a workflow
    could be."""
    try:
        doc = yaml_load.safe_load(text)
    except (yaml.YAMLError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def _jobs(doc: dict[str, Any]) -> list[dict[str, Any]]:
    jobs = doc.get("jobs")
    return [j for j in jobs.values() if isinstance(j, dict)] if isinstance(jobs, dict) else []


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def env_values(doc: dict[str, Any], text: str) -> dict[str, list[str]] | None:
    """Every value each `env` name is given anywhere in the workflow (top, job or step). None
    when a step writes to GITHUB_ENV: a name can then hold something the file doesn't show."""
    if _RUNTIME_ENV in text:
        return None
    out: dict[str, list[str]] = {}
    holders = [doc, *_jobs(doc), *(s for j in _jobs(doc) for s in _steps(j))]
    for holder in holders:
        env = holder.get("env")
        for name, value in env.items() if isinstance(env, dict) else []:
            out.setdefault(str(name).lower(), []).append("" if value is None else str(value))
    return out


def _ref_kind(ref: str, env: dict[str, list[str]] | None, seen: frozenset[str]) -> str:
    head, _, rest = ref.lower().partition(".")
    if head in ("secrets", "vars", "runner") and rest:
        return SAFE
    if head == "github":
        if rest == "head_ref" or (rest.startswith("event.") and not _EVENT_SAFE.search(rest)):
            return OUTSIDER
        return SAFE if rest in _GITHUB_SAFE or rest.startswith("event.") else UNTRACED
    if head == "env" and rest and env is not None and rest not in seen:
        values = env.get(rest)
        if not values:
            return UNTRACED
        kinds = {value_kind(v, env, seen | {rest}) for v in values}
        return OUTSIDER if OUTSIDER in kinds else UNTRACED if UNTRACED in kinds else SAFE
    return UNTRACED


def expression_kind(
    expr: str, env: dict[str, list[str]] | None, seen: frozenset[str] = frozenset()
) -> str:
    """SAFE when everything one `${{ }}` expression reads is a secret, a repo variable, a value
    GitHub sets or a constant of the workflow; OUTSIDER when it reads text an outsider writes
    (a pull request's title, a branch name); UNTRACED for anything we can't follow (inputs, step
    outputs, an index in brackets)."""
    bare = _QUOTED.sub("''", expr)
    kinds = {UNTRACED} if "[" in bare else set()
    for word, call in _WORD.findall(bare):
        if "." in word:
            kinds.add(_ref_kind(word, env, seen))
        elif not (word.lower() in _LITERALS or (call and word.lower() in _FUNCTIONS)):
            kinds.add(UNTRACED)  # a whole context (`github`, `env`) or a name we don't know
    return OUTSIDER if OUTSIDER in kinds else UNTRACED if UNTRACED in kinds else SAFE


def value_kind(
    value: str, env: dict[str, list[str]] | None, seen: frozenset[str] = frozenset()
) -> str:
    """The worst of the expressions in one string; SAFE for a string with none."""
    kinds = {expression_kind(e, env, seen) for e in _EXPR.findall(value)}
    return OUTSIDER if OUTSIDER in kinds else UNTRACED if UNTRACED in kinds else SAFE


def only_safe_expansions(text: str, rows: list[int]) -> bool:
    """Every `${{ }}` on the given lines (1-based) expands a value nobody outside controls.
    False when there is none on them, or the file can't be read as a workflow."""
    lines = text.splitlines()
    part = "\n".join(lines[n - 1] for n in sorted(set(rows)) if 0 < n <= len(lines))
    doc = load(text)
    if doc is None or not _EXPR.search(part):
        return False
    return value_kind(part, env_values(doc, text)) == SAFE


def _strings(value: Any, depth: int = 0) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict) and depth < 4:
        return [s for v in value.values() for s in _strings(v, depth + 1)]
    if isinstance(value, list) and depth < 4:
        return [s for v in value for s in _strings(v, depth + 1)]
    return []


def _step_reach(step: dict[str, Any], env: dict[str, list[str]] | None) -> str:
    uses = str(step.get("uses") or "").lower()
    if "checkout" in uses or "download-artifact" in uses or uses.startswith("./"):
        return RUNS_CODE  # a local action is code from the working tree
    given = step.get("with")
    inputs: dict[Any, Any] = given if isinstance(given, dict) else {}
    # Text that is run: any value we can't vouch for counts. Other inputs are data.
    code = _strings(step.get("run")) + _strings(inputs.get("script"))
    data = [s for key, v in inputs.items() if key != "script" for s in _strings(v)]
    if any(_FETCHES_CODE.search(s) for s in code + data):
        return RUNS_CODE
    if any(value_kind(s, env) != SAFE for s in code):
        return RUNS_CODE
    if any(value_kind(s, env) == OUTSIDER for s in data):
        return RUNS_CODE
    starts = "dispatch" in uses or any(_STARTS_WORKFLOW.search(s) for s in code + data)
    return HANDS_OFF if starts else NO_CODE


def pr_reach(file: str, texts: dict[str, str], hop: bool = True) -> str:
    """What a workflow on a risky trigger can do with a pull request. NO_CODE: no step checks
    out or downloads code, and nothing an outsider writes is expanded into a command or an
    action's input. RUNS_CODE: one does, or the file can't be read. HANDS_OFF: it calls or
    starts another workflow we could not read (one called from the same repo is read, one hop)."""
    text = texts.get(file)
    doc = load(text) if text is not None else None
    if text is None or doc is None or not _jobs(doc) or _FETCHES_CODE.search(text):
        return RUNS_CODE
    env = env_values(doc, text)
    found = {NO_CODE}
    for job in _jobs(doc):
        called = job.get("uses")
        if isinstance(called, str):
            target = called[2:].split("@")[0] if called.startswith("./") else ""
            read = hop and target in texts
            found.add(pr_reach(target, texts, False) if read else HANDS_OFF)
        found |= {_step_reach(step, env) for step in _steps(job)}
    return RUNS_CODE if RUNS_CODE in found else HANDS_OFF if HANDS_OFF in found else NO_CODE


_SPLIT = re.compile(r"&&|\|\||[;|]")
_LOCAL = re.compile(r"^(?:\.{1,2}(?:/|$|\[)|/|file:)")
_RUNNERS = frozenset({"npx", "bunx", "pipx", "uvx"})
# Flags that take the next word as their value.
_TAKES_VALUE = frozenset(
    {"--prefix", "-C", "--dir", "--cwd", "--cache", "--registry", "--filter", "-w", "--workspace"}
    | {"--omit", "--include", "--only", "-r", "--requirement", "--constraint", "--target"}
    | {"--index-url", "--extra-index-url", "--find-links", "--python", "--with", "--without"}
    | {"--group", "--extras"}
)
_OWN_ALWAYS = {
    ("npm", "ci"),
    ("npm", "clean-install"),
    ("poetry", "install"),
    ("pdm", "install"),
    ("uv", "sync"),
    ("bundle", "install"),
    ("composer", "install"),
    ("mix", "deps.get"),
}
_OWN_IF_NO_NAME = {
    ("npm", "install"),
    ("npm", "i"),
    ("yarn", ""),
    ("yarn", "install"),
    ("pnpm", "install"),
    ("pnpm", "i"),
    ("bun", "install"),
    ("bun", "i"),
    ("pip", "install"),
    ("pipenv", "install"),
}
_NAMES_ONE = {("npm", "add"), ("yarn", "add"), ("yarn", "global"), ("pnpm", "add"), ("bun", "add")}
_NAMES_ONE |= {("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x")}


def _command_kind(words: list[str]) -> str:
    """ "own" for a command that installs the project's own packages, "named" for one that
    installs or runs a package it names, "" for anything else."""
    while words and (words[0] in ("sudo", "-", "run:", "|", ">") or "=" in words[0]):
        words = words[1:]
    if not words:
        return ""
    tool = words[0].rsplit("/", 1)[-1].lower()
    rest = words[1:]
    if tool in ("python", "python3") and rest[:2] == ["-m", "pip"]:
        tool, rest = "pip", rest[2:]
    if tool == "uv" and rest[:1] == ["pip"]:
        tool, rest = "pip", rest[1:]
    tool = "pip" if tool == "pip3" else tool
    if tool in _RUNNERS:
        return "named"
    plain, lists, editable = [], False, False
    skip = False
    for word in rest:
        if skip:
            skip = False
        elif word in ("-e", "--editable"):
            editable = True  # its value is a package: a local folder or an address
        elif word in _TAKES_VALUE:
            skip = True
            lists = lists or word in ("-r", "--requirement")
        elif not word.startswith("-"):
            plain.append(word)
    sub, names = (plain[0] if plain else ""), plain[1:]
    if (tool, sub) in _OWN_ALWAYS:
        return "own"
    if (tool, sub) in _NAMES_ONE:
        return "named"
    if (tool, sub) not in _OWN_IF_NO_NAME:
        return ""
    if tool == "pip" and not (names or lists or editable):
        return ""
    return "own" if all(_LOCAL.match(n) for n in names) else "named"


def installs_own(line: str) -> bool:
    """The line installs only the project's own packages (`npm ci`, `npm install --prefix x`,
    `pip install -r requirements.txt`, `mix deps.get`) and names no package to fetch or run."""
    kinds = {_command_kind(part.split()) for part in _SPLIT.split(line)} - {""}
    return kinds == {"own"}
