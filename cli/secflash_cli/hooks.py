"""secflash hook pre-bash|post-edit --client <client> (and stop --client cursor): the hooks coding
agents run. pre-bash reads the command (secflash_cli.clients knows each client's JSON), finds the
install commands in it (also inside &&, ||, ;, | chains, after cd, env assignments, sudo or
secflash safe), checks their packages with check_packages and answers in that client's format:
Block refuses with the reasons, so the agent can pick the real package; Ask asks the person;
nothing to say, the client's own rules apply. post-edit checks the files the agent just wrote
(secflash_cli.edit_hook). SecFlash unreachable (owner decision 2026-11-24, fail open): allow
with one warning line; SECFLASH_STRICT=1 makes that a refusal. The whole hook answers within
LIMIT_S (pre-bash) or EDIT_LIMIT_S (post-edit, which waits for check_file's Opengrep part): past
it, the fail-open (or strict) answer is printed.
Uses: secflash_cli (clients, edit_hook, install_parse, safe, creds). Used by: secflash_cli.main,
the agents' hook settings written by secflash_cli.setup_cmds, tests/test_install_hooks.py,
tests/test_agent_plugs.py.
"""

import json
import os
import re
import shlex
import sys
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

import httpx

from secflash_cli import clients, edit_hook
from secflash_cli import creds as creds_mod
from secflash_cli.clients import CLIENTS, Answer
from secflash_cli.install_parse import TOOLS, Install, parse, tool_of
from secflash_cli.safe import ALLOW, ASK, BLOCK, check_installs, strict

EVENTS = ("pre-bash", "post-edit", "stop")
USAGE = (
    "Use: secflash hook pre-bash|post-edit --client "
    + "|".join(CLIENTS)
    + "\n     secflash hook stop --client cursor"
)
LIMIT_S = 10.0
# check_file waits up to 20 s for its Opengrep part (file_opengrep.WAIT_S) on a busy server.
EDIT_LIMIT_S = 28.0
MAX_INPUT = 1_000_000
PREFIX = "SecFlash: "
_OPERATORS = {"&&", "||", ";", "|", "&", "(", ")", "|&", ";;"}
_WRAPPERS = {"sudo", "env", "time", "command", "exec", "nohup", "nice", "doas"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Redirections and their targets (2>&1, > log.txt, &>>out, < in.txt), so a file name is never
# taken for a package.
_REDIRECT = re.compile(r"\d*>&\d+|\d*&?>>?\s*[^\s;&|()]+|\d*<\s*[^\s;&|()<]+")


def segments(command: str) -> list[list[str]]:
    """The simple commands in a shell line, split at && || ; | & ( ) and new lines, without
    redirections."""
    text = _REDIRECT.sub(" ", command.replace("\r", ""))
    lexer = shlex.shlex(text.replace("\n", " ; "), posix=True, punctuation_chars=";&|()")
    lexer.whitespace_split = True
    try:
        words = list(lexer)
    except ValueError:  # an unclosed quote: fall back to plain words
        words = re.split(r"\s+|(?=[;&|()])|(?<=[;&|()])", text.replace("\n", " ; "))
    out: list[list[str]] = [[]]
    for w in words:
        if not w:
            continue
        if w in _OPERATORS or set(w) <= set(";&|()"):
            out.append([])
        else:
            out[-1].append(w)
    return [s for s in out if s]


def _unwrap(words: list[str]) -> list[str]:
    """The command itself: no VAR=x in front, no sudo/env/time, no secflash safe [--i-know]."""
    w = list(words)
    while w:
        if _ASSIGN.match(w[0]):
            w = w[1:]
        elif tool_of(w[0]) in _WRAPPERS:
            w = w[1:]
            while w and w[0].startswith("-"):
                w = w[2:] if w[0] in ("-u", "-g", "-n") else w[1:]
        elif tool_of(w[0]) == "secflash" and w[1:2] == ["safe"]:
            w = [x for x in w[2:] if x != "--i-know"]
        else:
            break
    return w


def installs_in(command: str, cwd: Path) -> list[Install]:
    """Every install in the line, a bare npm install read against package.json in the folder
    the line is in at that point (a cd earlier in the chain moves it)."""
    out: list[Install] = []
    here = cwd
    for seg in segments(command):
        words = _unwrap(seg)
        if not words:
            continue
        if words[0] == "cd" and len(words) == 2:
            here = (here / os.path.expanduser(words[1])).resolve()
            continue
        if tool_of(words[0]) not in TOOLS and tool_of(words[0]) not in ("python", "python3", "py"):
            continue
        found = parse(words, here)
        if found is not None:
            out.append(found)
    return out


def _read_input(stdin: TextIO) -> dict[str, Any]:
    raw = stdin.read(MAX_INPUT)
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def answer(client: str, decision: str, reason: str) -> str:
    """The before-command hook's stdout for a decision ("" for none). decision: allow, ask, block
    or "warn" (an allow with one warning line)."""
    return clients.pre_answer(client, decision, reason).out


def decide(
    client: str,
    data: dict[str, Any],
    env: Mapping[str, str],
    *,
    http: httpx.Client | None = None,
    store: creds_mod.Store | None = None,
) -> tuple[str, str]:
    """(decision, reason) for one before-command hook call."""
    command, cwd = clients.command_of(client, data), clients.cwd_of(client, data)
    here = Path(str(cwd)) if cwd else Path.cwd()
    found = installs_in(command, here)
    if not any(i.packages for i in found):
        return ALLOW, ""
    checked = check_installs(found, env, http=http, store=store, timeout=LIMIT_S - 2)
    if checked.unreachable:
        if strict(env):
            return BLOCK, (
                f"{PREFIX}{checked.unreachable} The install wasn't checked and SECFLASH_STRICT "
                "is set, so it may not run."
            )
        return "warn", f"{PREFIX}{checked.unreachable.rstrip('. ')}. The install was not checked."
    if checked.verdict == BLOCK:
        return BLOCK, PREFIX + " ".join(checked.reasons) + (
            " Do not run this install. Find the real package name (its docs or the registry), "
            "then install that."
        )
    if checked.verdict == ASK:
        return ASK, PREFIX + " ".join(checked.reasons)
    return ALLOW, ""


def _pre_bash(client: str, data: dict[str, Any], env: Mapping[str, str], **kw: Any) -> Answer:
    try:
        decision, reason = decide(client, data, env, **kw)
    except Exception as exc:  # fail open (or strict) on anything unexpected
        why = f"{PREFIX}the check failed ({type(exc).__name__})."
        decision, reason = (BLOCK, why) if strict(env) else ("warn", why)
    return clients.pre_answer(client, decision, reason)


def _post_edit(client: str, data: dict[str, Any], env: Mapping[str, str], **kw: Any) -> Answer:
    try:
        result = edit_hook.check_edit(client, data, env, timeout=EDIT_LIMIT_S - 2, **kw)
    except Exception as exc:  # fail open (or strict) on anything unexpected
        why = f"the check failed ({type(exc).__name__})"
        result = edit_hook.Result()
        if strict(env):
            result.feedback.append(f"{PREFIX}{why} and SECFLASH_STRICT is set: stop and say so.")
        else:
            result.warnings.append(f"{PREFIX}{why}; the edit was not checked.")
    if client == "cursor":
        edit_hook.remember(env, data, result.feedback)
    return clients.post_answer(client, "\n\n".join(result.feedback), " ".join(result.warnings))


def _too_slow(event: str, client: str, env: Mapping[str, str]) -> Answer:
    if event == "pre-bash":
        if strict(env):
            return clients.pre_answer(
                client, BLOCK, f"{PREFIX}No answer in time and SECFLASH_STRICT is set."
            )
        return clients.pre_answer(
            client, "warn", f"{PREFIX}No answer in time; the install wasn't checked."
        )
    if strict(env):
        return clients.post_answer(
            client,
            f"{PREFIX}No answer in time and SECFLASH_STRICT is set: the file you just saved "
            "wasn't checked. Save it again to check it.",
            "",
        )
    return clients.post_answer(client, "", f"{PREFIX}No answer in time; the edit wasn't checked.")


def run_hook(
    argv: list[str],
    env: Mapping[str, str],
    *,
    stdin: TextIO = sys.stdin,
    out: TextIO = sys.stdout,
    err: TextIO = sys.stderr,
    http: httpx.Client | None = None,
    store: creds_mod.Store | None = None,
    limit: float | None = None,
) -> int:
    """secflash hook pre-bash|post-edit --client <client>, and stop --client cursor. The answer
    is in stdout (and stderr); the exit code is 0 but for Devin's refusal (2)."""
    event = argv[0] if argv else ""
    client = argv[argv.index("--client") + 1] if "--client" in argv[:-1] else ""
    known = event in EVENTS and client in CLIENTS and (event != "stop" or client == "cursor")
    if not known:
        print(USAGE, file=sys.stderr)
        return 2
    data = _read_input(stdin)
    if event == "stop":
        print(edit_hook.followup(env, data), file=out, flush=True)
        return 0
    lock = threading.Lock()
    done = threading.Event()
    sent: list[Answer] = []

    def write(ans: Answer) -> None:
        with lock:
            if done.is_set():
                return
            done.set()
            sent.append(ans)
            if ans.out:
                print(ans.out, file=out, flush=True)
            if ans.err:
                print(ans.err, file=err, flush=True)

    def too_slow() -> None:
        ans = _too_slow(event, client, env)
        write(ans)
        out.flush()
        if out is sys.stdout:
            os._exit(ans.code)  # a request still hanging must not keep the agent waiting

    if limit is None:
        limit = LIMIT_S if event == "pre-bash" else EDIT_LIMIT_S
    timer = threading.Timer(limit, too_slow)
    timer.daemon = True
    timer.start()
    try:
        run = _pre_bash if event == "pre-bash" else _post_edit
        ans = run(client, data, env, http=http, store=store)
    finally:
        timer.cancel()
    write(ans)
    return sent[0].code
