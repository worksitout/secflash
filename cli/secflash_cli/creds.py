"""Where the secflash command finds SecFlash's address and the MCP token. SECFLASH_URL and
SECFLASH_TOKEN win when set. Otherwise `secflash login` saved them: the address in a small config
file (config.json in the user's config folder), the token in the computer's own password store
through the keyring library (Windows Credential Manager, macOS Keychain, the Secret Service on
Linux). With no password store, the token goes into that config file, readable only by the
user, and login says so. The token is never printed. `secflash login` (run_login) asks for the
address once, signs in with the browser (secflash_cli.device), saves both and tries them once;
`secflash login --token` takes a token instead (typed, or one line on stdin for CI).
Uses: keyring (MIT, optional at import: without it the config file is used), httpx, webbrowser,
secflash_cli (mcp, device). Used by: secflash_cli.main, secflash_cli.safe, secflash_cli.hooks,
tests/test_safe_installs.py, tests/test_install_hooks.py.
"""

import getpass
import json
import os
import socket
import sys
import time
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, TextIO
from urllib.parse import urlsplit

import httpx

from secflash_cli.device import DeviceError, sign_in
from secflash_cli.mcp import McpClient, McpError, mask

SERVICE = "secflash"
TOKEN_KEY = "token"  # noqa: S105 (the entry's name, not a secret)


class Store(Protocol):
    def get(self, key: str) -> str | None: ...

    def set(self, key: str, value: str) -> None: ...


class KeyringStore:
    """The computer's password store through keyring."""

    def __init__(self, module: Any) -> None:
        self.keyring = module

    def get(self, key: str) -> str | None:
        value = self.keyring.get_password(SERVICE, key)
        return str(value) if value else None

    def set(self, key: str, value: str) -> None:
        self.keyring.set_password(SERVICE, key, value)


def system_store() -> Store | None:
    """The password store, or None when keyring isn't installed or has no usable backend."""
    try:
        import keyring  # noqa: PLC0415 (optional: the CI gate runs without it)

        backend = keyring.get_keyring()
        if "fail" in type(backend).__module__ or getattr(backend, "priority", 1) <= 0:
            return None
        return KeyringStore(keyring)
    except Exception:  # an absent or broken backend: use the config file
        return None


def config_path(env: Mapping[str, str]) -> Path:
    if sys.platform == "win32" and env.get("APPDATA"):
        base = Path(env["APPDATA"])
    elif env.get("XDG_CONFIG_HOME"):
        base = Path(env["XDG_CONFIG_HOME"])
    else:
        base = Path(env.get("HOME") or Path.home()) / ".config"
    return base / "secflash" / "config.json"


def read_config(env: Mapping[str, str]) -> dict[str, Any]:
    try:
        doc = json.loads(config_path(env).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def write_config(env: Mapping[str, str], doc: dict[str, Any]) -> Path:
    """The config file, created readable and writable by the user only."""
    path = config_path(env)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2)
    if os.name != "nt":
        path.chmod(0o600)  # an older file may have been created looser
    return path


@dataclass
class Creds:
    url: str
    token: str


def resolve(env: Mapping[str, str], store: Store | None = None) -> Creds | None:
    """The address and token to use, or None when either is missing."""
    saved = read_config(env)
    url = env.get("SECFLASH_URL", "").strip() or str(saved.get("url") or "")
    token = env.get("SECFLASH_TOKEN", "").strip()
    if not token:
        try:
            token = (store.get(TOKEN_KEY) if store else None) or ""
        except Exception:  # a locked or broken password store: fall back to the file
            token = ""
        token = token or str(saved.get("token") or "")
    return Creds(url, token) if url and token else None


def save(env: Mapping[str, str], url: str, token: str, store: Store | None) -> str:
    """Save both; returns where the token went, in plain words."""
    doc = {k: v for k, v in read_config(env).items() if k != "token"}
    doc["url"] = url
    where = ""
    if store is not None:
        try:
            store.set(TOKEN_KEY, token)
            where = "the computer's password store"
        except Exception:
            where = ""
    if not where:
        doc["token"] = token
    path = write_config(env, doc)
    return where or f"{path} (no password store was found; the file is readable only by you)"


def _flag_value(argv: list[str], flag: str) -> str:
    return argv[argv.index(flag) + 1] if flag in argv[:-1] else ""


def _read_token(ask_secret: Callable[[str], str], stdin: TextIO) -> str:
    """Typed and not shown at a terminal; one line from stdin otherwise (CI, a pipe)."""
    if not stdin.isatty():
        return stdin.readline().strip()
    return ask_secret("MCP token (sfm_..., from SecFlash > MCP > Tokens; not shown): ").strip()


def run_login(
    argv: list[str],
    env: Mapping[str, str],
    *,
    ask: Callable[[str], str] = input,
    ask_secret: Callable[[str], str] = getpass.getpass,
    store: Store | None = None,
    http: httpx.Client | None = None,
    out: TextIO = sys.stdout,
    stdin: TextIO = sys.stdin,
    open_browser: Callable[[str], object] = webbrowser.open,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """secflash login [--url URL] [--token]: with no --token, signs in with the browser (the
    address is asked once, then remembered); with --token, takes a token (typed, or a line on
    stdin). Saves both, then tries them once. Exit 0 saved, 1 the sign-in was denied, expired or
    failed, 2 a wrong address or token shape (nothing saved in either case)."""
    known = env.get("SECFLASH_URL", "").strip() or str(read_config(env).get("url") or "")
    url = _flag_value(argv, "--url") or known
    url = (url or ask("SecFlash address (https://...): ")).strip().rstrip("/")
    url = url.removesuffix("/api/mcp")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        print(
            f"secflash login: {url!r} isn't a web address like https://secflash.example.", file=out
        )
        return 2
    web = http or httpx.Client(timeout=15)
    if "--token" in argv:
        token = _read_token(ask_secret, stdin)
        if not token.startswith("sfm_"):
            print("secflash login: an MCP token starts with sfm_. Nothing was saved.", file=out)
            return 2
    else:
        print(f"Signing in to {url}", file=out)
        try:
            token = sign_in(
                url,
                http=web,
                name=socket.gethostname(),
                out=out,
                open_browser=open_browser,
                sleep=sleep,
            )
        except DeviceError as exc:
            print(f"secflash login: {exc}", file=out)
            return 1
    where = save(env, url, token, store)
    print(f"Saved the address {url}, and the token in {where}.", file=out)
    if env.get("SECFLASH_URL") or env.get("SECFLASH_TOKEN"):
        print(
            "Note: SECFLASH_URL or SECFLASH_TOKEN is set here, and wins over what was saved.",
            file=out,
        )
    try:
        McpClient(f"{url}/api/mcp", token, web).initialize()
        print("SecFlash answered: the token works.", file=out)
    except McpError as exc:
        print(f"Couldn't try it now: {mask(str(exc), token)}", file=out)
    return 0
