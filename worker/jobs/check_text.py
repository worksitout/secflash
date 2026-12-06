"""Checks one file's text as a coding agent writes it (the MCP tool check_file): the code scan's own
in-process readers only, on a path and text handed in, with nothing written, run or fetched. Per
file, by its path: SecFlash's own line rules (Python, JS/TS, Ruby, PHP, Java, Kotlin, C#, Rust,
C/C++, shell, Perl, the views, Symfony settings), the key patterns (every file), the Supabase
SQL rules (.sql), the browser-key rules (.env and client code), the payment webhook route rule
(SF-SEC-726, JS/TS and Python: it needs only the route's own file), and the mobile line rules
where the path is Android or iOS source. The Opengrep part runs on the worker
(worker.jobs.file_opengrep) and files its hits through pattern_rows here; app.mcptools.write_checks
folds them in with merged(). Each place is one finding, worded and rated the way
the code scan words and rates it, a key masked to its first and last 4 characters. The text is
held in memory only and never logged; it is untrusted, so only the readers' existing regexes
and text walks run on it.
Uses: worker.jobs (code_patterns own/rules/rating/files, code_rules, code_mobile, security.gitleaks,
secret_triage), core (codes, confidence, findings, repo_scope).
Used by: app.mcptools.write_checks (check_file), worker.jobs.file_opengrep,
tests/test_check_text.py.
"""

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from core.codes import resolve
from core.confidence import assess
from core.confidence import word as confidence_word
from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from core.repo_scope import dev_excludes, path_in_scope
from worker.jobs.code_mobile import _check_id as mobile_check_id
from worker.jobs.code_mobile import android_code, ios_code
from worker.jobs.code_mobile import texts as mobile_texts
from worker.jobs.code_patterns import own, own_settings, rating
from worker.jobs.code_patterns.files import language, migration, minified, vendored, view_file
from worker.jobs.code_patterns.flow import Flow
from worker.jobs.code_patterns.rules import CATEGORIES, rule_of
from worker.jobs.code_patterns.tools import MAX_FILE_BYTES
from worker.jobs.code_rules import (
    _JS_EXTS,
    MAX_UNITS,
    _sql_wanted,
    browserkeys,
    handlers,
    routechecks,
    sqlaccess,
    sqlfunctions,
    sqlpolicy,
)
from worker.jobs.code_rules import PREFIX as RULE_PREFIX
from worker.jobs.code_rules import SUMMARY as RULE_SUMMARY
from worker.jobs.code_rules.model import Place
from worker.jobs.secret_triage import by_file, docs_level, in_docs, not_a_secret
from worker.jobs.security import gitleaks

MAX_BYTES = MAX_FILE_BYTES  # the pattern scan's own cap per file: 512 KB
MAX_PATH = 300
TIME_LIMIT = 10.0  # seconds; checked between readers (app.mcptools.write_checks holds the hard cap)
MAX_FINDINGS = 100
PATTERN_PREFIX = "code.pattern."
SECRET_PREFIX = "code.secret."  # noqa: S105 (a check id prefix)
WINDOW = 3  # lines either side of a key, for the "is it really a secret" judgement
OWN = "SecFlash's own rules"
KEYS = "key patterns"
SQL = "Supabase SQL rules"
BROWSER_KEYS = "browser key rules"
WEBHOOKS = "payment webhook rule"
ANDROID = "Android rules"
IOS = "iOS rules"
_ENV = re.compile(r"(?:^|/)\.env(?:\.[\w.-]+)?$")
_ANDROID = re.compile(r"(?:^|/)(?:android/|src/(?:main|release)/(?:java|kotlin)/)")
_ANDROID_SKIP = re.compile(r"/(?:debug|androidTest|test|sharedTest)/")
_SENTENCE_END = re.compile(r"(?<=[.])\s+(?=[A-Z])")
_KEY_FIX = (
    "Take the key out of the file and read it from an environment variable or a secrets manager; "
    "if the file was ever committed or shared, revoke the key and make a new one."
)


class Refused(ValueError):
    """The input can't be checked; the message is safe to show (it never quotes the text)."""


class TooSlow(RuntimeError):
    """The readers ran past the time limit."""


@dataclass
class FileCheck:
    path: str
    language: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    checked_by: list[str] = field(default_factory=list)
    in_scope: bool = True
    note: str = ""


def clean_path(path: str) -> str:
    """The path as a repo-relative name with forward slashes. Only a name: nothing opens it."""
    p = (path or "").strip().replace("\\", "/")
    if not p or len(p) > MAX_PATH or "\x00" in p or any(ord(c) < 32 for c in p):
        raise Refused(
            f"Give the file's path as it is called in the repo, at most {MAX_PATH} characters."
        )
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def check_size(text: str) -> int:
    """The text's size in bytes; Refused when it is over the cap or not text."""
    size = len(text.encode("utf-8", errors="replace"))
    if size > MAX_BYTES:
        raise Refused(
            f"The file is {size:,} bytes; at most {MAX_BYTES:,} are checked. Split it, or let the "
            "code scan read it from the repo."
        )
    if "\x00" in text:
        raise Refused("That isn't a text file, so there is nothing to check.")
    return size


def in_scope(path: str, include: list[str], exclude: list[str]) -> bool:
    """Whether the app's code scan reports on this path (its scope plus the development files)."""
    return path_in_scope(path, include, exclude + dev_excludes(include))


def language_of(path: str) -> str:
    """A short name for what the file is, for the answer: the own rules' language, else the kind."""
    if lang := own.language_of(path):
        return lang
    end = path.rsplit("/", 1)[-1].lower()
    if end.endswith(".sql"):
        return "sql"
    if _ENV.search(path):
        return "env"
    if end.endswith((".yaml", ".yml")):
        return "yaml"
    for ending, lang in {**android_code.ENDINGS, **ios_code.ENDINGS}.items():
        if end.endswith(ending):
            return lang
    if end.endswith((".vue", ".svelte")):
        return "sfc"
    return "text"


def _sentence(text: str) -> str:
    """The first sentence of a longer text."""
    return _SENTENCE_END.split(text.strip(), maxsplit=1)[0]


def _row(
    check_id: str,
    severity: Severity,
    line: int,
    what: str,
    fix: str,
    path: str,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    code = resolve(check_id, Category.code.value)
    ev = {"file": path, "line": line or None, **(evidence or {})}
    conf = assess(check_id, severity.value, ev, Category.code.value, "", path)
    return {
        "line": line or None,
        "code": code.code,
        "category": code.name,
        "severity": severity.value,
        "what": _sentence(what),
        "fix": _sentence(fix),
        "confidence": confidence_word(conf.level),
    }


def _rule_id(kind: str) -> str:
    return RULE_PREFIX + kind


# --- Readers ---------------------------------------------------------------------------------


def _own(path: str, text: str) -> list[dict[str, Any]] | None:
    """SecFlash's own line rules, rated by the path rule (a traced value into SQL, a shell, code
    run or a template in production code is critical). None when no rule reads this file."""
    end = path.rsplit("/", 1)[-1]
    settings = end.endswith((".yaml", ".yml")) and "config/" in path
    lang = own.language_of(path)
    if not settings and (lang is None or (language(end) is None and not view_file(end))):
        return None
    head = text[:4096].encode("utf-8", errors="replace")[:4096]
    if not settings and (minified(head) or (lang == "js" and vendored(head, path))):
        return None
    found = own_settings.symfony_yaml(text) if settings else own.check_text(path, text, lang)
    return pattern_rows(path, [(own.TOOL, f.rule, f.line, own.flow_of(path, f)) for f in found])


def pattern_rows(path: str, hits: list[tuple[str, str, int, Flow | None]]) -> list[dict[str, Any]]:
    """Pattern hits (tool, rule id, line, flow) as rows, filed and rated the way the code scan
    files and rates them: the rule's category and level, SQL text in a migration dropped unless
    a value was followed into it, and the path rule (rating.py). Our own rules use it here and
    the Opengrep part (worker.jobs.file_opengrep) on the worker."""
    made: list[tuple[FindingIn, str]] = []
    for tool, rule_id, line, flow in hits:
        rule = rule_of(tool, rule_id)
        if rule is None:
            continue
        if rule.category == "sql" and flow is None and migration(path):
            continue  # SQL text in a migration: run by the developer, as the code scan judges it
        evidence: dict[str, Any] = {
            "category": rule.category,
            "file": path,
            "tool": tool,
            "tools": [tool],
            "rules": [rule_id],
            "line": line,
            "lines": [line],
        }
        if flow is not None:
            evidence["flows"] = [{"line": line, **flow.evidence()}]
        item = FindingIn(
            check_id=PATTERN_PREFIX + rule.category,
            category=Category.code,
            severity=rule.level,
            title=CATEGORIES[rule.category].title,
            location=path,
            evidence=evidence,
        )
        made.append((item, rule.what))
    rating.rate([m for m, _ in made])
    return [
        _row(
            m.check_id,
            m.severity,
            int(m.evidence["line"] or 0),
            what,
            CATEGORIES[m.evidence["category"]].fix,
            path,
            {k: v for k, v in m.evidence.items() if k not in ("file", "line")},
        )
        for m, what in made
    ]


def _keys(path: str, text: str) -> list[dict[str, Any]]:
    """Keys written in the text, by the rules the code scan's key check uses, without those that
    are public by design or that the line shows to be no secret. A key is masked (first and last
    4 characters) and held in memory only."""
    out: list[dict[str, Any]] = []
    lines = text.splitlines()
    hits = gitleaks.scan_text(text)
    # A key a provider's own rule names is not listed a second time under the generic rule.
    named = {(h["line"], h["masked"]) for h in hits if not str(h["rule"]).startswith("generic")}
    for hit in hits:
        rule, line = str(hit["rule"]), int(hit["line"])
        if rule.startswith("generic") and (hit["line"], hit["masked"]) in named:
            continue
        if hit.get("public") or by_file(rule, path):
            continue
        window = "\n".join(lines[max(0, line - 1 - WINDOW) : line + WINDOW])
        keys = gitleaks.rule_secrets(window, rule)
        if keys and not_a_secret(rule, path, keys, window, text, line):
            continue
        del keys
        severity = Severity.medium if hit.get("test_key") else Severity.critical
        if in_docs(path) and (lower := docs_level(rule)) is not None:
            severity = lower
        what = f"A key ({rule}, {hit['masked']}) is written in this file."
        out.append(_row(SECRET_PREFIX + rule, severity, line, what, _KEY_FIX, path, {"rule": rule}))
    return out


def _rule_rows(
    path: str, places: list[Place], check_id_of: Callable[[str], str], summary: dict[str, str]
) -> list[dict[str, Any]]:
    """The places of the SQL, browser-key and mobile rules, worded as the code scan words them."""
    out = []
    for p in places:
        check_id = check_id_of(p.kind)
        code = resolve(check_id, Category.code.value)
        fix = code.preset.steps[0] if code.preset and code.preset.steps else ""
        what = summary.get(p.kind, "{what}").format(what=p.what)
        out.append(_row(check_id, p.severity, p.line, what, fix, path))
    return out


def _sql(path: str, text: str) -> list[dict[str, Any]] | None:
    if not path.lower().endswith(".sql") or not _sql_wanted(path, text):
        return None
    files = [(path, text)]
    tables = sqlpolicy.read(files)
    places = [
        *sqlpolicy.places(tables),
        *sqlfunctions.places(sqlfunctions.read(files)),
        *sqlaccess.places(sqlaccess.read(files), tables),
    ]
    return _rule_rows(path, places, _rule_id, RULE_SUMMARY)


def _browser_keys(path: str, text: str) -> list[dict[str, Any]] | None:
    if _ENV.search(path):
        places = browserkeys.env_places(path, text)
    elif path.endswith(browserkeys.CLIENT_EXTS):
        places = browserkeys.code_places(path, text)[0]
    else:
        return None
    return _rule_rows(path, places, _rule_id, RULE_SUMMARY)


def _webhooks(path: str, text: str) -> list[dict[str, Any]] | None:
    """The route rule that needs only the route's own file: a payment webhook that never checks
    its signature (SF-SEC-726), on the handlers the code scan cuts out of it. The login check
    (SF-SEC-725) and the rate limit are left to the code scan: a middleware or a mount in
    another file can cover a route, and one file can't show that."""
    if not path.endswith((*_JS_EXTS, ".py")) or _ENV.search(path):
        return None
    places = []
    seen: set[str] = set()
    for unit in handlers.units(path, text)[:MAX_UNITS]:
        if unit.path in seen:
            continue
        done, place = routechecks.webhook(unit)
        if done:
            seen.add(unit.path)
        if place is not None:
            places.append(place)
    return _rule_rows(path, places, _rule_id, RULE_SUMMARY)


def _mobile(path: str, text: str) -> tuple[str, list[dict[str, Any]]] | None:
    if path.endswith(tuple(android_code.ENDINGS)):
        if not _ANDROID.search(f"/{path}") or _ANDROID_SKIP.search(f"/{path}"):
            return None
        name, places = ANDROID, android_code.check_text(path, text)
    elif path.endswith(tuple(ios_code.ENDINGS)):
        name, places = IOS, ios_code.check_text(path, text)
    else:
        return None
    return name, _rule_rows(path, places, mobile_check_id, mobile_texts.SUMMARY)


# --- The check -------------------------------------------------------------------------------


def check(path: str, text: str, time_limit: float = TIME_LIMIT) -> FileCheck:
    """Every reader that fits the path, one after the other, within the time limit. Raises
    Refused for input it won't read and TooSlow past the limit; never reads or writes a file."""
    rel = clean_path(path)
    check_size(text)
    out = FileCheck(rel, language_of(rel))
    stop_at = time.monotonic() + time_limit

    def ran(name: str, rows: list[dict[str, Any]] | None) -> None:
        if time.monotonic() > stop_at:
            raise TooSlow("The check ran past its time limit.")
        if rows is not None:
            out.checked_by.append(name)
            out.findings += rows

    ran(OWN, _own(rel, text))
    ran(KEYS, _keys(rel, text))
    ran(SQL, _sql(rel, text))
    ran(BROWSER_KEYS, _browser_keys(rel, text))
    ran(WEBHOOKS, _webhooks(rel, text))
    mobile = _mobile(rel, text)
    if mobile is not None:
        ran(*mobile)
    out.findings = merged(out.findings)
    return out


def merged(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rows without repeats (one line, code and text once), by line and the worse first, capped.
    Also folds the Opengrep part's rows into the rest (app.mcptools.write_checks)."""
    seen: set[tuple[Any, ...]] = set()
    unique = []
    for row in rows:
        key = (row["line"], row["code"], row["what"])
        if key not in seen:
            seen.add(key)
            unique.append(row)
    unique.sort(key=lambda r: (r["line"] or 0, -SEVERITY_RANK[Severity(r["severity"])]))
    return unique[:MAX_FINDINGS]
