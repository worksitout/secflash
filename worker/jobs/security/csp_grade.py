"""Content security policy grade, part of the headers check: Google's CSP Evaluator (a pinned
npm package run with Node, infra/csp-evaluator/run-csp.mjs) reads each page's enforced policy and
says what lets scripts get around it. Three findings: an allowed host known to serve files that
can run any script (SF-SEC-115), weak settings like a wildcard or a missing object-src
(SF-SEC-116), and mistakes the browser ignores, like a misspelt directive (SF-SEC-117). It also
sharpens SF-SEC-104: a policy whose 'unsafe-inline' browsers ignore (a nonce or hash is there too)
is not reported as allowing inline scripts.

Text in, text out: the evaluator fetches nothing. Guesses it marks "maybe" are left out, except
'unsafe-eval' (the evaluator rates it "medium maybe"; it is an info gap in SF-SEC-116). A header
holding several policies is not graded (each one would have to allow a script).
Uses: subprocess (node), core.findings. Used by: worker.jobs.security.headers.
"""

import json
import os
import shutil
import subprocess  # noqa: S404 (fixed binary and arguments, no shell)
from pathlib import Path
from typing import Any

from core.findings import Category, FindingIn, Severity

INFRA = Path(__file__).resolve().parents[3] / "infra" / "csp-evaluator"
TIMEOUT = 30
MAX_POLICY = 8_000  # characters of one policy handed to the evaluator
MAX_POLICIES = 20  # different policies graded per scan
GRADED = ("headers.csp_bypass_host", "headers.csp_weak", "headers.csp_syntax")

# The evaluator's severities (finding.ts) and the ones kept.
HIGH, SYNTAX, MEDIUM = 10, 20, 30
# Its finding types (finding.ts Type).
MISSING_SEMICOLON, UNKNOWN_DIRECTIVE, INVALID_KEYWORD, NONCE_CHARSET = 100, 101, 102, 106
MISSING_DIRECTIVES, UNSAFE_INLINE, UNSAFE_EVAL, PLAIN_SCHEMES, WILDCARD = 300, 301, 302, 303, 304
SCRIPT_BYPASS, OBJECT_BYPASS, NONCE_LENGTH, IP_SOURCE, DEPRECATED, SRC_HTTP = (
    305, 306, 307, 308, 309, 310,
)  # fmt: skip
BYPASS = (SCRIPT_BYPASS, OBJECT_BYPASS)
PARSER = (MISSING_SEMICOLON, UNKNOWN_DIRECTIVE, INVALID_KEYWORD, NONCE_CHARSET)


def runner() -> Path | None:
    """run-csp.mjs next to its installed node_modules: the worker image's copy, or the repo's
    own after `npm ci` in infra/csp-evaluator (dev and tests)."""
    for cand in (
        os.environ.get("SECFLASH_CSP_RUNNER", ""),
        "/opt/secflash-csp/run-csp.mjs",
        str(INFRA / "run-csp.mjs"),
    ):
        if cand and Path(cand).is_file() and (Path(cand).parent / "node_modules").is_dir():
            return Path(cand)
    return None


def single(policy: str) -> bool:
    """One policy in the header. Two headers arrive joined by a comma: not graded."""
    return bool(policy.strip()) and "," not in policy


def evaluate(policies: list[str]) -> dict[str, list[dict[str, Any]]] | None:
    """The evaluator's findings for each policy, or None when it isn't installed or failed (then
    nothing about the grade is known, and its old issues stay open)."""
    node, script = shutil.which("node"), runner()
    wanted = list(dict.fromkeys(p[:MAX_POLICY] for p in policies if single(p)))[:MAX_POLICIES]
    if not wanted:
        return {}
    if node is None or script is None:
        return None
    try:
        proc = subprocess.run(  # noqa: S603
            [node, str(script)],
            input=json.dumps(wanted),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=TIMEOUT,
            check=False,
            env={"PATH": os.environ.get("PATH", ""), "NODE_OPTIONS": "--max-old-space-size=128"},
        )
        if proc.returncode != 0:
            return None
        found = json.loads(proc.stdout)
    except (subprocess.TimeoutExpired, ValueError, OSError):
        return None
    if not isinstance(found, list) or len(found) != len(wanted):
        return None
    return dict(zip(wanted, found, strict=True))


def _what(f: dict[str, Any]) -> str:
    """One plain line about one of the evaluator's findings."""
    d, v, t = str(f.get("directive", "")), str(f.get("value", "")), int(f.get("type") or 0)
    lines = {
        MISSING_DIRECTIVES: f"{d} is not set",
        PLAIN_SCHEMES: f"{d} allows scripts from any site through {v}",
        WILDCARD: f"{d} allows any site ({v})",
        SCRIPT_BYPASS: f"{d} allows {v}, which serves files that can run any script",
        OBJECT_BYPASS: f"{d} allows {v}, which serves plugin files that can run any script",
        NONCE_LENGTH: f"the nonce in {d} is too short to be hard to guess",
        SRC_HTTP: f"{d} allows {v} over plain http",
        UNSAFE_EVAL: f"{d} lets scripts turn text into code ('unsafe-eval')",
        IP_SOURCE: f"{d} allows a bare IP address ({v})",
        MISSING_SEMICOLON: f"a semicolon is missing in {d}",
        UNKNOWN_DIRECTIVE: f"{d} is not a directive browsers know",
        INVALID_KEYWORD: f"{v} in {d} is not a keyword browsers know",
        NONCE_CHARSET: f"the nonce in {d} has characters a nonce can't have",
    }
    return lines.get(t, f"{d} {v}".strip())


def _kept(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The evaluator's sure findings: high, medium and syntax; never its "maybe" guesses, but
    always 'unsafe-eval' (it lets scripts turn text into code whatever the evaluator's doubt)."""
    return [
        f
        for f in found
        if f.get("severity") in (HIGH, SYNTAX, MEDIUM) or f.get("type") == UNSAFE_EVAL
    ]


def inline_ignored(found: list[dict[str, Any]]) -> bool:
    """The evaluator read the policy and did not find 'unsafe-inline' in force: a nonce or hash
    makes browsers ignore it."""
    return not any(f.get("type") == UNSAFE_INLINE for f in found)


def _finding(
    check_id: str, sev: Severity, title: str, url: str, summary: str, items: list[str],
    policy: str, ev_base: dict[str, Any], fix: str,
) -> FindingIn:  # fmt: skip
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=sev,
        title=title,
        location=url,
        summary=summary,
        evidence={
            **ev_base,
            "problems": items,
            "header": f"content-security-policy: {policy[:500]}",
            "tool": "CSP Evaluator",
        },
        fix=fix,
    )


def findings_for(
    url: str, policy: str, found: list[dict[str, Any]], ev_base: dict[str, Any]
) -> list[FindingIn]:
    """Findings for one page's policy from the evaluator's results. 'unsafe-inline' is left to
    SF-SEC-104 (headers.csp_unsafe_inline), which the headers check already reports."""
    kept = _kept(found)
    bypass = [f for f in kept if f.get("type") in BYPASS and f.get("severity") == HIGH]
    syntax = [f for f in kept if f.get("type") in PARSER]
    weak = [
        f for f in kept if f not in bypass and f not in syntax and f.get("type") != UNSAFE_INLINE
    ]
    out: list[FindingIn] = []
    if bypass:
        hosts = sorted({str(f.get("value", "")) for f in bypass})
        out.append(
            _finding(
                "headers.csp_bypass_host",
                Severity.medium,
                "Content security policy allows a host that lets scripts around it",
                url,
                f"The policy allows {', '.join(hosts[:5])}. Files on "
                + ("that host" if len(hosts) == 1 else "these hosts")
                + " can be made to run any script, so an attacker who can add one tag to the "
                "page can use them to get past the policy.",
                [_what(f) for f in bypass],
                policy,
                ev_base,
                "Allow only the exact script addresses you use, or switch to nonces with "
                "'strict-dynamic' so host names no longer decide what runs.",
            )
        )
    if weak:
        high = any(f.get("severity") == HIGH for f in weak)
        out.append(
            _finding(
                "headers.csp_weak",
                Severity.medium if high else Severity.info,
                "Content security policy has gaps",
                url,
                "The policy is there, but these settings let an injected script run anyway: "
                + "; ".join(_what(f) for f in weak[:4])
                + ("." if len(weak) <= 4 else f"; and {len(weak) - 4} more."),
                [_what(f) for f in weak],
                policy,
                ev_base,
                "Set object-src 'none' and base-uri 'none', drop wildcards and bare https: from "
                "script-src, and list only the hosts you use.",
            )
        )
    if syntax:
        out.append(
            _finding(
                "headers.csp_syntax",
                Severity.info,
                "Content security policy has mistakes browsers skip",
                url,
                "Browsers skip the parts of a policy they can't read, so these lines protect "
                "nothing: " + "; ".join(_what(f) for f in syntax[:4]) + ".",
                [_what(f) for f in syntax],
                policy,
                ev_base,
                "Fix the spelling and separate each directive with a semicolon.",
            )
        )
    return out


def grade(findings: list[FindingIn], pages: list[dict[str, Any]]) -> tuple[list[FindingIn], bool]:
    """The headers check's findings with the policy grade added, and whether the grade ran. A
    page whose 'unsafe-inline' browsers ignore loses its SF-SEC-104 finding. pages are the
    headers check's fetched pages (url, status, final_url, headers)."""
    policies = {
        p["url"]: p["headers"].get("content-security-policy", "")
        for p in pages
        if p.get("headers", {}).get("content-security-policy")
    }
    results = evaluate(list(policies.values()))
    if results is None:
        return findings, False
    out = list(findings)
    for page in pages:
        url = page["url"]
        policy = policies.get(url, "")
        found = results.get(policy[:MAX_POLICY]) if single(policy) else None
        if found is None:
            continue
        if inline_ignored(found):
            out = [
                f
                for f in out
                if not (f.check_id == "headers.csp_unsafe_inline" and f.location == url)
            ]
        base = {"status": page.get("status"), "final_url": page.get("final_url")}
        out += findings_for(url, policy, found, base)
    return out, True
