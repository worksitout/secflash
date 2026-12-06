"""Keys in a mobile build's readable tree, by the gitleaks rules SecFlash already uses.

Where the key scanner is installed (the worker image: Betterleaks, or gitleaks,
worker.jobs.secret_tool), it reads the whole tree with
--redact and says only which rule matched in which file, line and column. The few characters
around each match are then judged in memory by worker.jobs.security.gitleaks, the same code that
judges keys in a site's JavaScript: it masks the key (first and last four characters), knows
the keys that are public by design, and reads a JWT's payload to tell a Supabase anon key from
a service_role key. Without the program the same rules run in Python, piece by piece, under a
time budget: Python's regex engine needs about 8 seconds per megabyte of strings, so a large
build may be read only in part, and the result then says so.

No key is ever stored, logged or tried against the service that issued it.
Uses: worker.jobs.security.gitleaks, worker.jobs.code_scan (run_tool), worker.jobs.code_upload
(the gitleaks command for a folder), worker.jobs.build (readable, manifest.finding).
Used by: worker.jobs.build.finds.
"""

import json
import subprocess  # noqa: S404 (only its exception types)
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.findings import FindingIn, Severity
from worker.jobs.build.manifest import finding
from worker.jobs.build.readable import Readable
from worker.jobs.security import gitleaks

MAX_KEYS = 60
MAX_LEAKS = 400  # matches of the program looked at; a build with more has a pattern, not keys
WINDOW = 400  # characters kept on each side of a match while it is judged
PIECE = 256 * 1024
BUDGET_SECONDS = 90
Hit = dict[str, Any]
# How sure the look at a token's payload is (worker.jobs.security.tokens), as a severity.
TIER_SEVERITY = {"high": Severity.critical, "medium": Severity.medium, "suspicious": Severity.info}


@dataclass
class KeyRead:
    # (the judged hit, the build's file it is in, how many places it was seen)
    hits: list[tuple[Hit, str, int]] = field(default_factory=list)
    status: str = ""
    complete: bool = True  # False: part of the build wasn't read for keys

    def findings(self) -> list[FindingIn]:
        return [key_finding(hit, origin, places) for hit, origin, places in self.hits]


def pieces(path: Path, size: int) -> Iterator[str]:
    """A text file in pieces of about `size` characters, each ending at a line end when the
    file has any, so a long file never sits in memory whole."""
    with path.open("r", encoding="utf-8", errors="replace") as f:
        while True:
            chunk = f.read(size)
            if not chunk:
                return
            yield chunk + (f.readline() if not chunk.endswith("\n") else "")


DECOMPILED = "class "  # how worker.jobs.build.decompile names a file of decompiled source
GENERIC = "generic-api-key"  # the catch-all rule: any long random value near a word like "key"


class _Tally:
    def __init__(self) -> None:
        self.seen: dict[tuple[str, str], tuple[Hit, str, int]] = {}

    def add(self, hit: Hit, origin: str) -> None:
        # One key is one finding, whichever rules matched it (a specific rule and the generic
        # one often both do); a key with no characters to show is told apart by its rule.
        # Two tokens can share their first and last characters; what they are tells them apart.
        kind = str((hit.get("jwt") or {}).get("kind", ""))
        at = (kind, hit["masked"]) if len(hit["masked"]) > 1 else (hit["rule"], hit["masked"])
        first = self.seen.get(at)
        if first is None and len(self.seen) < MAX_KEYS:
            self.seen[at] = (hit, origin, 1)
        elif first is not None:
            kept, where, places = first
            if where.startswith(DECOMPILED) and not origin.startswith(DECOMPILED):
                # Also in a file of the build itself: that place is there whether or not the
                # code was turned back into source, so the issue keeps one place over time.
                where = origin
                self.seen[at] = (kept, where, places)
            if kept["rule"] == GENERIC and hit["rule"] != GENERIC:
                self.seen[at] = (hit, where, places)  # the specific rule names the key better
            elif hit["rule"] == kept["rule"]:
                self.seen[at] = (kept, where, places + 1)

    def hits(self) -> list[tuple[Hit, str, int]]:
        return list(self.seen.values())


def find(tree: Readable) -> KeyRead:
    from worker.jobs.code_scan import run_tool  # the code scan's runner; imported late (cycle)
    from worker.jobs.code_upload import gitleaks_dir_cmd, rel_file

    try:
        raw = run_tool(gitleaks_dir_cmd(str(tree.root)))
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        return KeyRead(status=f"failed: {str(exc)[:200]}", complete=False)
    if raw is None:
        return _in_python(tree)
    try:
        leaks = json.loads(raw or "[]")
    except ValueError as exc:
        return KeyRead(status=f"unreadable output: {exc}", complete=False)
    tally = _Tally()
    by_file: dict[str, list[dict[str, Any]]] = {}
    for leak in leaks[:MAX_LEAKS]:
        by_file.setdefault(rel_file(str(leak.get("File", "")), tree.root), []).append(leak)
    for rel, found in by_file.items():
        if rel not in tree.files:
            continue
        for leak, text in _windows(tree.root / rel, found):
            tally.add(_judge(leak, text), tree.origin(rel))
    return KeyRead(tally.hits(), f"ran: {len(tally.seen)} found", complete=len(leaks) <= MAX_LEAKS)


def _windows(path: Path, leaks: list[dict[str, Any]]) -> Iterator[tuple[dict[str, Any], str]]:
    """The text around each match: its line, cut to WINDOW characters either side of it."""
    wanted: dict[int, list[dict[str, Any]]] = {}
    for leak in leaks:
        wanted.setdefault(int(leak.get("StartLine") or 0), []).append(leak)
    last = max(wanted)
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, start=1):
            for leak in wanted.get(number, []):
                start = max(0, int(leak.get("StartColumn") or 1) - 1 - WINDOW)
                end = int(leak.get("EndColumn") or len(line)) + WINDOW
                yield leak, line[start:end]
            if number >= last:
                return


def _judge(leak: dict[str, Any], text: str) -> Hit:
    """The match as our own rules see it (masked, public or not, a JWT's kind). A match only
    the program's rules know is kept with the rule's name and no characters of the key."""
    hits = gitleaks.scan_text(text)
    same = [h for h in hits if h["rule"] == leak.get("RuleID")]
    if same or hits:
        return (same or hits)[0]
    return {
        "rule": str(leak.get("RuleID") or "key"),
        "description": str(leak.get("Description") or ""),
        "masked": "…",
        "public": None,
        "test_key": False,
        "jwt": None,
    }


def _in_python(tree: Readable) -> KeyRead:
    tally = _Tally()
    started = time.monotonic()
    for read, rel in enumerate(sorted(tree.files)):
        for text in pieces(tree.root / rel, PIECE):
            if time.monotonic() - started > BUDGET_SECONDS:
                return KeyRead(
                    tally.hits(),
                    f"key scanner not installed; our copy of gitleaks' rules read {read} of "
                    f"{len(tree.files)} files in {BUDGET_SECONDS} seconds: {len(tally.seen)} found",
                    complete=False,
                )
            for hit in gitleaks.scan_text(text):
                tally.add(hit, tree.origin(rel))
    return KeyRead(
        tally.hits(),
        f"key scanner not installed; our copy of gitleaks' rules ran: {len(tally.seen)} found",
    )


def key_finding(hit: Hit, origin: str, places: int) -> FindingIn:
    """One key, masked. Public-by-design keys (a Google API key for Firebase, a Stripe
    publishable key, a Supabase anon key) are info: expected in an app, worth restricting."""
    jwt = hit.get("jwt")
    evidence = {"key": hit["masked"], "rule": hit["rule"], "places": places}
    # A token's place names what it is, so two tokens in one file are two issues.
    what = f"jwt.{jwt['kind']}" if jwt else hit["rule"]
    where = f"{origin}#{what}:{hit['masked']}"
    if jwt and jwt["public"]:
        return finding(
            "build.public_key.supabase-anon",
            Severity.info,
            "Supabase anon key in the build (public by design)",
            where,
            "The Supabase anon key is meant to ship in the app. It is only safe if Row Level "
            "Security is on for every table.",
            "Turn on Row Level Security for every table and write a policy for each.",
            **evidence,
        )
    if jwt:
        service = jwt["kind"] == "supabase_service_role"
        return finding(
            f"build.key.jwt.{jwt['kind']}",
            TIER_SEVERITY.get(jwt["tier"], Severity.medium),
            "Supabase service_role key in the build" if service else "Login token in the build",
            where,
            "Its payload was decoded (never used) to judge it: "
            + (
                "it skips every database security rule."
                if service
                else "anyone who unpacks the app can read and replay it."
            ),
            "Rotate it now and keep it on your server only. An app gets short-lived tokens "
            "after login.",
            kind=jwt["kind"],
            **evidence,
        )
    if hit["public"]:
        return finding(
            f"build.public_key.{hit['rule']}",
            Severity.info,
            f"{hit['public']} in the build (public by design)",
            where,
            "This kind of key is meant to ship in an app. Check that it is restricted, so "
            "others can't use it on your bill.",
            "In the key's console, restrict it to your app (package name and signing "
            "certificate, or bundle ID) and to the APIs it needs.",
            **evidence,
        )
    return finding(
        f"build.key.{hit['rule']}",
        Severity.medium if hit["test_key"] else Severity.critical,
        f"Secret key in the build: {hit['description'] or hit['rule']}",
        where,
        "Anyone who downloads the app can unpack it and read this key.",
        "Revoke the key now and issue a new one. Keep it on your server and let the app call "
        "your server instead.",
        **evidence,
    )
