"""The three things looked for in one MCP server entry of an agent config file: a key or token
written in as a literal value (not a ${VAR} or ${input:...} reference), a server package started
with no fixed version (npx, bunx, pnpm dlx, uvx, pipx run...), and an address over plain http to
a host that isn't local. Pure: values in, what was found out. A found value is handed back only so
the caller can find its line; it must never be stored or logged.
Uses: ipaddress, urllib, worker.jobs.security.gitleaks (shannon), .config.
Used by: worker.jobs.code_agents.
"""

import ipaddress
import re
from urllib.parse import urlsplit

from worker.jobs.code_agents.config import Server
from worker.jobs.security.gitleaks import shannon

_SECRET_NAME = re.compile(
    r"(?i)api[_-]?key|token|secret|passw|pwd|auth|credential|cookie|private[_-]?key|access[_-]?key"
)
_VARIABLE = re.compile(r"\$\{[^}]*\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%")
_PLACEHOLDER = re.compile(
    r"(?i)your|xxxx|change|example|placeholder|replace|insert|todo|dummy|redacted|\*\*\*|<[^>]*>|"
    r"\.\.\."
)
_SCHEME = re.compile(r"(?i)^(bearer|basic|token)\s+")
_URL_PASSWORD = re.compile(r"://[^/\s:@]+:([^@/\s]+)@")
_STAND_IN_PASSWORDS = {"pass", "password", "passwd", "pwd", "secret", "user", "username"}
_DUMMY_ADDRESS = re.compile(r"(?i)\b(?:dummy|placeholder)\b")
_FLAG = re.compile(r"^--?([\w-]+)(?:=(.*))?$", re.S)
MIN_SECRET = 16
MIN_ENTROPY = 3.0

_SHELLS = {"cmd", "/c", "/d", "/s", "env"}
_ASSIGNMENT = re.compile(r"^[A-Za-z_]\w*=")
_NODE = {("npx",), ("bunx",), ("pnpx",), ("pnpm", "dlx"), ("yarn", "dlx"), ("bun", "x")}
_PYTHON = {("uvx",), ("uv", "tool", "run"), ("pipx", "run")}
_NODE_VALUE_FLAGS = {"-p", "--package"}
_PYTHON_VALUE_FLAGS = {"--from"}
_SKIPPED_VALUE_FLAGS = {"-c", "--call", "--with", "--python", "--index-url", "--registry"}
_NODE_PINNED = re.compile(r"(@[^/@]+/)?[^@]+@v?\d+\.\d+\.\d+\S*")
_PYTHON_PINNED = re.compile(r".+(==|@)v?\d+(\.\d+)*\S*")
_NOT_A_PACKAGE = re.compile(r"^[./~]|^[A-Za-z]:[\\/]|://|^(file|git|github|git\+\w+):")
_LOCAL_NAMES = {"localhost", "host.docker.internal"}
_LOCAL_ENDINGS = (".localhost", ".local", ".internal", ".lan", ".home.arpa")


def _is_secret(value: str) -> bool:
    """A literal that could be a key: long and mixed enough, with no variable in it and not a
    stand-in like "your-api-key"."""
    if _VARIABLE.search(value) or _PLACEHOLDER.search(value):
        return False
    rest = _SCHEME.sub("", value.strip())
    return len(rest) >= MIN_SECRET and shannon(rest) >= MIN_ENTROPY


def _password_in(value: str) -> bool:
    """An address with a real-looking password in it. Not one whose password is a variable or
    a stand-in word (user:pass@localhost), or whose host or path says it is a dummy."""
    found = _URL_PASSWORD.search(value)
    if not found or _VARIABLE.search(found[1]) or _PLACEHOLDER.search(found[1]):
        return False
    rest = value[found.end() :]
    return found[1].lower() not in _STAND_IN_PASSWORDS and not _DUMMY_ADDRESS.search(rest)


def literal_secrets(server: Server) -> list[tuple[str, str]]:
    """(where, value) of each literal key in the entry: "env GITHUB_TOKEN", "header Authorization",
    "argument --api-key", or an address with a password in it."""
    out: list[tuple[str, str]] = []
    for kind, values in (("env", server.env), ("header", server.headers)):
        for name, value in values.items():
            if (_SECRET_NAME.search(name) and _is_secret(value)) or _password_in(value):
                out.append((f"{kind} {name}", value))
    words = server.words
    for i, word in enumerate(words):
        flag = _FLAG.match(word)
        if flag and _SECRET_NAME.search(flag[1]):
            value = flag[2] if flag[2] is not None else "".join(words[i + 1 : i + 2])
            if not value.startswith("-") and _is_secret(value):
                out.append((f"argument {word.split('=')[0]}", value))
        elif _password_in(word):
            out.append(("argument with an address", word))
    out += [("address", url) for url in server.urls if _password_in(url)]
    return out


def _program(word: str) -> str:
    name = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(cmd|exe|bat)$", "", name)


def _package(rest: list[str], value_flags: set[str]) -> str | None:
    """The package a runner is asked for: the value of --package/--from, else the first word
    that isn't an option."""
    first = None
    skip = False
    for i, word in enumerate(rest):
        if skip:
            skip = False
            continue
        name, _, value = word.partition("=")
        if name in value_flags:
            return value or "".join(rest[i + 1 : i + 2]) or None
        if name in _SKIPPED_VALUE_FLAGS:
            skip = not value
        elif not word.startswith("-") and first is None:
            first = word
    return first


def unpinned(server: Server) -> str | None:
    """The package this server is started from when no exact version is given (none, @latest, a
    range). None for a pinned one, a local path, a git address or any other kind of command."""
    words = list(server.words)
    while words and (
        {words[0].lower(), _program(words[0])} & _SHELLS or _ASSIGNMENT.match(words[0])
    ):
        words.pop(0)  # cmd /c npx ..., env NAME=value npx ...
    names = tuple(_program(w) for w in words)
    for runners, flags, pinned in (
        (_NODE, _NODE_VALUE_FLAGS, _NODE_PINNED),
        (_PYTHON, _PYTHON_VALUE_FLAGS, _PYTHON_PINNED),
    ):
        runner = next((r for r in runners if names[: len(r)] == r), None)
        if runner is None:
            continue
        package = _package(words[len(runner) :], flags)
        if not package or _VARIABLE.search(package) or _NOT_A_PACKAGE.search(package):
            return None
        return None if pinned.fullmatch(package) else package
    return None


def _is_local(host: str) -> bool:
    if host in _LOCAL_NAMES or host.endswith(_LOCAL_ENDINGS) or "." not in host and ":" not in host:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_loopback or address.is_private or address.is_link_local


def plain_http(server: Server) -> list[tuple[str, str]]:
    """(host, address) of each plain-http address that leaves the machine and its own network."""
    out = []
    for value in (*server.urls, *server.words):
        if not value.lower().startswith("http://"):
            continue
        try:
            host = (urlsplit(value).hostname or "").lower()
        except ValueError:
            continue
        if host and not _VARIABLE.search(host) and not _is_local(host):
            out.append((host, value))
    return out


def named_secret(name: str, value: str) -> bool:
    """Whether a setting's literal value is a key: a secret-looking name with a long, mixed value
    that is no variable or stand-in, or an address with a password in it. For the other config
    readers (worker.jobs.cloud_setup)."""
    return (bool(_SECRET_NAME.search(name)) and _is_secret(value)) or _password_in(value)
