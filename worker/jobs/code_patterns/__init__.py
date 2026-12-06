"""Code pattern scan, part of the code scan: risky coding patterns in the repo's own source (SQL
built from strings, eval/exec, shell commands from input, weak crypto, TLS checks off, passwords
in code, unescaped HTML) found by Bandit (Python), ESLint with our fixed rules (JS/TS, and the
script blocks, v-html and {@html} of Vue and Svelte files) and gosec (Go), and request data
followed to a dangerous call, in the same file or another, by Opengrep with our own rules
(Python, JS/TS, Ruby, PHP, Elixir, C#, Rust, C/C++, Dart, Scala, Lua). Our own line rules
(own.py; Python, JS/TS, Ruby, PHP) add what none of those has a rule for: templates built from
input, XML entities, MongoDB queries, sign-in tokens, the CSRF check, mass assignment, passwords
under MD5 or SHA-1, archive unpacking and redirects. They read Java and Kotlin server code next
to Opengrep (which follows request data through Spring, servlets, JAX-RS and Ktor), and are the
only reader of shell scripts and Perl, and of ERB, Haml, Slim, Blade, Twig and Razor views (for
output that skips the template's escaping), and read C# server code next to Opengrep (switches
that turn a protection off, SQL or a command built from a value), Rust server code next to it
(switches, weak hashing and random numbers, keys in the code), C/C++ next to it (unbounded
copies, format strings, shell commands, certificate checks off) and Dart, Scala and Lua next to
it (SQL or a shell line built from a value, certificate checks off, weak hashing and random
numbers, a Lapis or Kong redirect); Opengrep follows request data through Swift servers and
our own rules read Swift, Groovy, PowerShell and Phoenix templates. Opengrep also follows it
through VB.NET, Clojure, Apex, Crystal (Kemal, Lucky, Amber), R (Shiny, plumber) and Go
(net/http, gin, Echo, Fiber, chi, beego; next to gosec); our own rules read Solidity contracts
(SF-SEC-770..773), F# (following its request data themselves), VB.NET's switches and Apex
sharing, permission checks (SF-SEC-774) and keys. Source in a language none of them reads
(files.OTHER_LANGS, empty today) is counted and named in the scanners notes as
not looked at, less what another reader of the code scan read (read_elsewhere). SQL text in a
database migration is dropped unless request data was followed into it.
Results are filed into a handful of categories (SF-SEC-704..711, 716, 717, 735..742,
760..763, 770..774):
one finding per category per file with every line listed, so two tools on one line are one place;
low-confidence results dropped, at most CATEGORY_CAP files per category, a traced path, then the
worse rating, then shipped code first (the rest counted in the scanners notes and kept open). Code
snippets and tool messages are never stored (they can quote a password); the GitHub line link
shows the code. An Opengrep place also keeps its flow: the lines the data passes, as locations,
and the names of what the source reads (flow_names). Medium is the most a pattern gets, except
request data traced into SQL, a shell, code run or a template in production code: critical
(rating.py). A finding in helper code inside the repo (helpers.py) is marked as such.
Uses: worker.jobs.code_patterns.{rules,tools,opengrep_run,opengrep_wins,files,flow,refine,helpers,
rating}, core.findings, core.scan_notes.
Used by: worker.jobs.code_scan, worker.jobs.change_review (the changed files and lines only).
"""

import subprocess  # noqa: S404 (only for its TimeoutExpired)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from core.findings import SEVERITY_RANK, Category, FindingIn, Severity
from core.scan_notes import LANG_NAMES, in_sentence
from worker.jobs.code_patterns import rating
from worker.jobs.code_patterns.files import folder_counts, migration
from worker.jobs.code_patterns.helpers import mark_helpers, mark_setup
from worker.jobs.code_patterns.opengrep_run import run_opengrep
from worker.jobs.code_patterns.opengrep_wins import read_by_opengrep, traced_wins
from worker.jobs.code_patterns.refine import refine
from worker.jobs.code_patterns.rules import CATEGORIES, TOOLS, Rule, rule_of
from worker.jobs.code_patterns.tools import (
    Hit,
    RunOut,
    collect,
    run_bandit,
    run_eslint,
    run_gosec,
    run_own,
)

PREFIX = "code.pattern."
# Files listed per category, the worst first (listing_order); the rest are counted and named in
# the scanners notes. As many as the API routes a scan lists (code_routes.MAX_ROUTES): a repo
# with more than this of one kind is a pathological one, and the database stays small.
CATEGORY_CAP = 500
CATEGORY_LINE = "files not listed"  # the scanners line that counts them
MAX_LINES = 20  # line numbers kept per finding
MAX_FLOWS = 10  # places per finding that keep their flow (each at most flow.MAX_STEPS steps)
TOOL_NAMES = {
    "bandit": "Bandit",
    "eslint": "ESLint",
    "gosec": "gosec",
    "opengrep": "Opengrep",
    "sfrules": "SecFlash's own rules",
}
# Which languages each tool reads, in the order they run, one at a time. A language can have
# several tools: _finding folds what they say about one file and category into one issue.
TOOL_LANGS = {
    "bandit": ("python",),
    "eslint": ("js", "sfc"),
    "gosec": ("go",),
    "opengrep": (
        "python",
        "js",
        "ruby",
        "php",
        "elixir",
        "csharp",
        "rust",
        "c",
        "dart",
        "scala",
        "lua",
        "vb",
        "clojure",
        "apex",
        "swift",
        "crystal",
        "r",
        "go",
        "java",
    ),
    "sfrules": (
        "python",
        "js",
        "ruby",
        "php",
        "java",
        "csharp",
        "rust",
        "shell",
        "perl",
        "c",
        "dart",
        "scala",
        "lua",
        "solidity",
        "vb",
        "fsharp",
        "apex",
        "swift",
        "groovy",
        "powershell",
    ),
}
NOT_CHECKED = "languages not checked"  # the scanners line naming them
MIN_UNCOVERED = 5  # files of a language no tool reads before the scan names it


@dataclass
class PatternScan:
    findings: list[FindingIn] = field(default_factory=list)
    scanners: dict[str, str] = field(default_factory=dict)  # tool -> what happened
    not_run: set[str] = field(default_factory=set)  # tools that didn't run (missing, failed)
    unread: set[str] = field(default_factory=set)  # files not looked at
    # (category, file) found but not listed, because the category has more files than the cap
    capped: set[tuple[str, str]] = field(default_factory=set)
    stats: dict[str, Any] = field(default_factory=dict)
    # In-scope files per language no tool here reads, before the MIN_UNCOVERED cut.
    uncovered: dict[str, int] = field(default_factory=dict)

    def read_elsewhere(self, counts: dict[str, int]) -> None:
        """Another reader of the code scan read files this scan counted as not read (the
        mobile check reads an iOS app's Swift and its .h headers): they are not named any more."""
        left = {name: n - counts.get(name, 0) for name, n in self.uncovered.items()}
        self.uncovered = {name: n for name, n in left.items() if n > 0}
        _name_uncovered(self)

    def keep_open(self, check_id: str, evidence: dict[str, Any] | None) -> bool:
        """Whether an open pattern issue this scan didn't report must stay open: its tool
        didn't run, its file wasn't read, or it was found again but left off the capped list.
        A file the scan no longer flags closes, capped category or not."""
        if not check_id.startswith(PREFIX):
            return False
        ev = evidence or {}
        return (
            ev.get("tool") in self.not_run
            or bool(self.not_run.intersection(ev.get("tools") or ()))
            or ev.get("file") in self.unread
            or (check_id.removeprefix(PREFIX), str(ev.get("file"))) in self.capped
        )


def level(rule: Rule, hit: Hit) -> Severity | None:
    """Conservative: a guess the tool itself isn't sure of is dropped, and what the tool calls
    low becomes info. Never critical here: a pattern is not proof the hole can be reached. Only
    a finding whose flow traces request data into SQL, a shell, code run or a template rises
    (rating.py)."""
    if hit.confidence.upper() == "LOW":
        return None
    if hit.severity.upper() == "LOW":
        return Severity.info
    return rule.level


def listing_order(f: FindingIn) -> tuple[int, int, int, str]:
    """Which files of a category are listed first when it has more than CATEGORY_CAP: a traced
    path from the request, then the worse rating, then the app's own shipped code before a
    test, example, seed, generated, vendored or helper file, then the file's name."""
    ev = f.evidence
    return (
        0 if rating.traced(ev) else 1,
        -SEVERITY_RANK[f.severity],
        0 if rating.production(ev) else 1,
        str(ev.get("file") or ""),
    )


def to_findings(
    hits: list[Hit], repo: str, sha: str, root: Path | None = None
) -> tuple[list[FindingIn], dict[str, dict[str, Any]], set[tuple[str, str]]]:
    """(findings, per-category counts, the (category, file) pairs found but not listed) from the
    raw hits. root (the cloned repo): helper code inside it is marked before the cap, so it is
    listed after the app's own code."""
    groups: dict[tuple[str, str], list[tuple[Hit, Rule, Severity]]] = {}
    for h in hits:
        rule = rule_of(h.tool, h.rule)
        sev = level(rule, h) if rule else None
        if rule is None or sev is None:
            continue
        groups.setdefault((rule.category, h.file), []).append((h, rule, sev))
    by_cat: dict[str, list[FindingIn]] = {}
    for (cat, file), items in groups.items():
        by_cat.setdefault(cat, []).append(_finding(cat, file, items, repo, sha))
    every = [f for found in by_cat.values() for f in found]
    if root is not None:
        # A package's own scripts/ folder, a command-line tool, a build script, and a setup
        # script that creates the whole database: marked here.
        mark_helpers(root, [f.evidence for f in every])
        mark_setup(root, [f.evidence for f in every], rating.CRITICAL_CATEGORIES)
    # Before the cap, so a traced critical is never the one left off a long list.
    rating.rate(every)
    out: list[FindingIn] = []
    counts: dict[str, dict[str, Any]] = {}
    capped: set[tuple[str, str]] = set()
    for cat, found in sorted(by_cat.items()):
        found.sort(key=listing_order)
        counts[cat] = {
            "found": len(found),
            "shown": min(len(found), CATEGORY_CAP),
            "title": CATEGORIES[cat].title,
        }
        if len(found) > CATEGORY_CAP:
            capped.update((cat, str(f.evidence["file"])) for f in found[CATEGORY_CAP:])
            for f in found[:CATEGORY_CAP]:
                f.evidence["category_total"] = len(found)
        out += found[:CATEGORY_CAP]
    return out, counts, capped


def not_listed(counts: dict[str, dict[str, Any]]) -> str:
    """The scanners line for files found but left off a category's list; "" when none was."""
    over = [
        (int(c["found"]) - int(c["shown"]), str(c.get("title") or cat))
        for cat, c in sorted(counts.items())
        if int(c["found"]) > int(c["shown"])
    ]
    if not over:
        return ""
    n = sum(left for left, _ in over)
    named = ", ".join(f"{left:,} {in_sentence(title)}" for left, title in over)
    return (
        f"{n:,} more file{'s' if n != 1 else ''} found but not listed ({named}): each kind lists "
        f"at most {CATEGORY_CAP:,} files, the worst first"
    )


def _flows(items: list[tuple[Hit, Rule, Severity]], lines: list[int]) -> list[dict[str, Any]]:
    """The flow of each listed place that has one (only Opengrep gives one), by line. Two hits on
    one line are one place: the first flow is kept."""
    by_line: dict[int, dict[str, Any]] = {}
    for h, _, _ in items:
        if h.flow and h.line not in by_line:
            by_line[h.line] = {"line": h.line, **h.flow.evidence()}
    return [by_line[n] for n in lines[:MAX_LINES] if n in by_line][:MAX_FLOWS]


def _finding(
    cat: str, file: str, items: list[tuple[Hit, Rule, Severity]], repo: str, sha: str
) -> FindingIn:
    lines = sorted({h.line for h, _, _ in items if h.line})
    first = lines[0] if lines else 0
    # In the order of the first hit, so `tool` stays what it was for a file only one tool flagged.
    tools = list(dict.fromkeys(h.tool for h, _, _ in items))
    rules = sorted({h.rule for h, _, _ in items})
    what = list(dict.fromkeys(r.what for _, r, _ in sorted(items, key=lambda i: i[0].line)))
    sev = max((s for _, _, s in items), key=lambda s: SEVERITY_RANK[s])
    places = len(lines) or len(items)
    where = f"{file}:{first}" if first else file
    blob = f"https://github.com/{repo}/blob/{sha}/{quote(file)}"
    flows = _flows(items, lines)
    return FindingIn(
        check_id=PREFIX + cat,
        category=Category.code,
        severity=sev,
        title=f"{CATEGORIES[cat].title} in {where}" + (f" ({places} places)" if places > 1 else ""),
        # One issue per category per file: the line numbers live in the evidence, so the issue
        # keeps its identity when code above it moves.
        location=f"{repo}/{file}",
        summary=f"{'; '.join(what)}. Found by "
        f"{' and '.join(TOOL_NAMES[t] for t in tools)} ({', '.join(rules)}) on "
        f"line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines[:MAX_LINES])) or '?'}.",
        evidence={
            "category": cat,
            "tool": tools[0],
            "tools": tools,
            "rules": rules,
            "file": file,
            "line": first or None,
            "lines": lines[:MAX_LINES],
            "places": places,
            "commit": sha[:12],
            "link": f"{blob}#L{first}" if first else blob,
            "links": [f"{blob}#L{n}" for n in lines[:5]],
            **({"flows": flows} if flows else {}),
        },
        # The category's fix, and what a rule found here adds for its own case.
        fix=" ".join([CATEGORIES[cat].fix, *dict.fromkeys(r.fix for _, r, _ in items if r.fix)]),
    )


def _without_migration_sql(hits: list[Hit]) -> tuple[list[Hit], int]:
    """The hits without SQL text built from strings in database migrations, and how many were
    dropped: a migration is run by the developer and no visitor's input reaches it. One where
    request data was followed into the SQL (it has a flow) is kept."""
    kept = [
        h
        for h in hits
        if h.flow is not None
        or not migration(h.file)
        or getattr(rule_of(h.tool, h.rule), "category", "") != "sql"
    ]
    return kept, len(hits) - len(kept)


def _name_uncovered(out: PatternScan) -> None:
    """Languages no tool here reads, with enough files to matter: say so, so a clean result
    isn't read as "checked"."""
    others = {name: n for name, n in out.uncovered.items() if n >= MIN_UNCOVERED}
    out.scanners.pop(NOT_CHECKED, None)
    if others:
        listed = [f"{n:,} {name}" for name, n in sorted(others.items(), key=lambda kv: -kv[1])]
        out.scanners[NOT_CHECKED] = (
            f"{' and '.join(filter(None, [', '.join(listed[:-1]), listed[-1]]))} files weren't "
            "looked at: no pattern tool reads these languages"
        )
    out.stats["uncovered"] = others


def scan(
    root: Path,
    repo: str,
    sha: str,
    include: list[str],
    exclude: list[str],
    work: Path,
    go_cache: Path | None = None,
    only: dict[str, set[int]] | None = None,
) -> PatternScan:
    """Run each tool on the repo's in-scope files of its languages, one after the other, and
    turn the hits into findings. A tool that is missing or fails is reported and its old issues
    stay open. only (a change review): the files to read, each with the lines to report; a hit
    on any other line is dropped before the findings are made."""
    out = PatternScan()
    files = collect(root, include, exclude, only)
    out.unread |= files.skipped
    hits: list[Hit] = []
    og_read: set[str] = set()  # Java and Kotlin files Opengrep read (opengrep_wins)
    for tool, langs in TOOL_LANGS.items():
        todo = [f for lang in langs for f in files.files[lang]]
        if tool == "sfrules":
            todo += files.views  # ERB, Haml, Slim, Blade, Twig, Razor: unescaped output
        if not todo:
            names = [LANG_NAMES[lang] for lang in langs]
            wanted = " or ".join(filter(None, [", ".join(names[:-1]), names[-1]]))
            out.scanners[tool] = f"no {wanted} files"
            continue
        try:
            res: RunOut | None
            if tool == "bandit":
                res = run_bandit(root, todo, sorted(TOOLS["bandit"]))
            elif tool == "eslint":
                res = run_eslint(root, todo, work)
            elif tool == "gosec":
                res = run_gosec(root, todo, sorted(TOOLS["gosec"]), work, go_cache)
            elif tool == "sfrules":
                res = run_own(root, todo, files.config)
            else:
                res = run_opengrep(root, todo, work)
                og_read = read_by_opengrep(root, todo, res.unread) if res else set()
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
            # A failed tool proves nothing; the others still run.
            out.scanners[tool] = f"failed: {str(exc)[:200]}"
            out.not_run.add(tool)
            continue
        if res is None:
            out.scanners[tool] = "not installed"
            out.not_run.add(tool)
            continue
        hits += res.hits
        out.unread |= res.unread
        unread = f", {len(res.unread)} not readable" if res.unread else ""
        stopped = f" (stopped at the {res.stopped})" if res.stopped else ""
        out.scanners[tool] = (
            f"ran on {len(todo)} file{'s' if len(todo) != 1 else ''}{unread}{stopped}"
        )
        if tool == "opengrep":
            out.stats["opengrep"] = {
                "peak_mb": res.peak_mb,
                "seconds": res.seconds,
                "stopped": res.stopped,
                "errors": res.errors,
                "parsed": res.parsed,
                "narrowed": res.narrowed,
            }
    hits = traced_wins(hits, og_read)
    if only is not None:
        hits = [h for h in hits if h.line in only.get(h.file, ())]
    # What one file shows to be harmless is dropped or lowered here (ESLint does it in its rules).
    hits = refine(root, hits)
    hits, dropped = _without_migration_sql(hits)
    out.findings, counts, out.capped = to_findings(hits, repo, sha, root)
    if line := not_listed(counts):
        out.scanners[CATEGORY_LINE] = line
    # Helper code (marked in to_findings) doesn't ship for sure: a traced path there stays
    # medium (code_scope then rates it one step lower, as before).
    raised = rating.settle(out.findings)
    if files.vendored:
        # Someone else's library copied into the repo: its holes are the dependency scan's.
        n = len(files.vendored)
        out.scanners["third-party files"] = (
            f"{n} librar{'ies' if n != 1 else 'y'} copied into the repo not checked"
        )
    out.stats |= {
        "files": {lang: len(f) for lang, f in files.files.items()},
        # Files read per folder, two levels down: the Visuals page sizes its blocks by them.
        "folders": folder_counts([f for lang in files.files.values() for f in lang] + files.views),
        "skipped": len(files.skipped),
        "vendored": len(files.vendored),
        "unread": len(out.unread),
        "categories": counts,
        "migration_sql": dropped,
        # Rated by the path rule (rating.py); the first scan with it is quiet about the rises.
        rating.STAT: rating.RATING,
        "critical_paths": raised,
    }
    for lang, n in files.cut.items():
        # A cap cut the work: say how much was looked at, so a clean result isn't read as whole.
        done = len(files.files[lang])
        out.scanners[f"{lang} file cap"] = (
            f"checked {done:,} of {done + n:,} {LANG_NAMES.get(lang, lang)} files; "
            f"the other {n:,} weren't looked at"
        )
    out.stats["cut"] = dict(files.cut)
    out.uncovered = dict(files.uncovered)
    _name_uncovered(out)
    for tool in TOOL_LANGS:
        if out.scanners.get(tool, "").startswith("ran"):
            n = sum(1 for f in out.findings if tool in f.evidence["tools"])
            out.scanners[tool] += f": {n} found"
    return out
