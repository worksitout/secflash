"""Does the app's own code use a package with a known hole? One pass over the clone's source
files, read as text, collects the names they import (JavaScript and TypeScript, Python, Rust, Go)
and the names package.json scripts and tool config files load. Each package finding then says:
imported by your code, used only by the build, not imported anywhere, or couldn't tell. A crate
that only another crate needs (Cargo.lock says which) is "couldn't tell", named with the crate
your code uses that needs it. Packages of other ecosystems (Ruby, PHP, Java, .NET, Elixir, Dart,
Swift) are not read: always "couldn't tell". A hole in a package the code never imports is medium
at most (rank). Nothing from the repo is run.
Uses: core.findings, core.repo_scope, worker.jobs (repo_scan and code_patterns.tools for the file
rules, code_deps for the likely-attack rule, code_reach_names, code_reach_rust). Used by:
worker.jobs.code_scan, tests.
"""

import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from core.findings import FindingIn, Severity
from core.repo_scope import path_in_scope
from worker.jobs import code_reach_rust
from worker.jobs.code_deps import likely_attacked
from worker.jobs.code_deps_rows import rated_at_most
from worker.jobs.code_patterns.files import SKIP_SUFFIXES
from worker.jobs.code_reach_names import (
    NPM_BY_NAME,
    NPM_COMMANDS,
    PY_BY_NAME,
    PY_IMPORT_NAMES,
    PY_SAME_NAME,
)
from worker.jobs.repo_scan import MAX_FILE_BYTES, SKIP_DIRS, storable

MAX_FILES = 20_000
MAX_LOCK_BYTES = 30_000_000
PLACES = 3  # files named per package
IMPORTED, BUILD, NONE, UNKNOWN = "imported", "build", "none", "unknown"
THROUGH_CRATE = "a crate your code uses needs it"

JS_EXT = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro")
CSS_EXT = (".css", ".scss", ".sass", ".less", ".pcss")
LANG_OF = {"npm": "js", "PyPI": "py", "crates.io": "rs", "Go": "go"}
LANG_WORDS = {"js": "JavaScript or TypeScript", "py": "Python", "rs": "Rust", "go": "Go"}

# Config files of build and lint tools: what they import or name is used by the build, not by
# the app's code.
_TOOLS = (
    "next|nuxt|vite|vitest|jest|webpack|rspack|rollup|esbuild|tsup|tsdown|babel|postcss|tailwind"
    "|eslint|prettier|stylelint|svelte|astro|remix|gatsby|vue|craco|metro|karma|playwright"
    "|cypress|commitlint|lint-staged|drizzle|turbo|nodemon|release|knip|orval|codegen"
)
_CONFIG = re.compile(
    rf"(?:(?:{_TOOLS})\.config\.(?:[cm]?[jt]s|json)"
    r"|(?:vite|vitest)\.workspace\.[cm]?[jt]s"
    r"|gatsby-(?:config|node)\.[cm]?[jt]s|[Gg]ulpfile\.[cm]?[jt]s|Gruntfile\.js"
    r"|\.(?:eslintrc|babelrc|prettierrc|postcssrc|stylelintrc|lintstagedrc|mocharc|swcrc)"
    r"(?:\.[a-z]+)?"
    r"|[jt]sconfig(?:\.[\w-]+)?\.json)"
)
# package.json keys other than scripts that name packages a tool loads.
_PKG_TOOL_KEYS = (
    "eslintConfig",
    "babel",
    "jest",
    "prettier",
    "postcss",
    "stylelint",
    "lint-staged",
)
_DEP_KEYS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

_JS = re.compile(
    r"""(?:\bfrom\s*|\bimport\s*|\b(?:import|require|require\.resolve)\s*\(\s*)"""
    r"""(['"`])([^'"`\n$]{1,214})\1"""
)
_CSS = re.compile(
    r"""@(?:import|plugin|config|use|forward|reference)\s+(?:url\(\s*)?['"]([^'"\n]{1,214})['"]"""
)
_NPM_NAME = re.compile(r"(?:@[a-z0-9~][\w.~-]*/)?[a-z0-9~][\w.~-]*")
# Expo and React Native packages are linked into the mobile app whether or not a file imports them.
_NATIVE = re.compile(r"(?:expo|react-native)(?:$|-)|@expo/|@react-native")
_WORD = re.compile(r"@?[A-Za-z0-9_][\w.@/-]*")
_PY = re.compile(
    r"^[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b"
    r"|import[ \t]+([A-Za-z_][\w.]*(?:[ \t]+as[ \t]+\w+)?"
    r"(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*(?:[ \t]+as[ \t]+\w+)?)*))",
    re.M,
)
_PY_BY_NAME = re.compile(r"""(?:import_module|__import__)\(\s*['"]([A-Za-z_][\w.]*)['"]""")
_GO = re.compile(
    r'^[ \t]*(?:import[ \t]+)?(?:[\w.]+[ \t]+)?"([\w.~-]+\.[\w.~-]+/[^"\s]+)"[ \t\r]*$', re.M
)


def npm_package(spec: str) -> str | None:
    """The package an import names: "@scope/pkg/sub" is "@scope/pkg", "pkg/sub" is "pkg". None
    for a file path, a path alias ("@/lib", "~/lib", "#lib") or a Node built-in."""
    spec = spec.strip().lower().removeprefix("~")
    if not spec or spec[0] in "./#" or spec.startswith(("@/", "node:", "bun:", "http:", "https:")):
        return None
    parts = spec.split("/")
    name = "/".join(parts[:2]) if spec[0] == "@" else parts[0]
    return name if _NPM_NAME.fullmatch(name) else None


@dataclass
class Reach:
    """What one pass over the repo's source found. `seen` is per language: imported name to
    [files that import it, the first few of them]."""

    seen: dict[str, dict[str, list[Any]]] = field(
        default_factory=lambda: {"js": {}, "py": {}, "rs": {}, "go": {}}
    )
    files: dict[str, int] = field(default_factory=lambda: {"js": 0, "py": 0, "rs": 0, "go": 0})
    build: dict[str, str] = field(default_factory=dict)  # npm name or command: where it is named
    declared: set[str] = field(default_factory=set)  # npm packages a package.json lists
    peers: dict[str, set[str]] = field(default_factory=dict)  # npm package: the ones that need it
    crates: dict[str, str] = field(default_factory=dict)  # crate in a Cargo.toml: the name in code
    crate_users: dict[str, set[str]] = field(default_factory=dict)  # crate: the crates needing it
    own_crates: set[str] = field(default_factory=set)  # Cargo.lock packages that are the repo's
    capped: bool = False  # the file cap cut the pass short: "not imported" can't be said

    def _add(self, lang: str, names: Iterable[str], rel: str) -> None:
        seen = self.seen[lang]
        for name in set(names):
            entry = seen.setdefault(name, [0, []])
            entry[0] += 1
            if len(entry[1]) < PLACES:
                entry[1].append(rel)

    def _build(self, names: Iterable[str | None], where: str) -> None:
        for name in names:
            if name:
                self.build.setdefault(name, where)

    # --- reading -----------------------------------------------------------------------------

    def read_js(self, rel: str, text: str, config: bool) -> None:
        names = [npm_package(m.group(2)) for m in _JS.finditer(text)]
        if rel.endswith((".vue", ".svelte", ".astro")):
            names += [npm_package(m.group(1)) for m in _CSS.finditer(text)]
        if config:
            self._build(names, rel)
            self._words(text, rel)
            return
        self.files["js"] += 1
        self._add("js", [n for n in names if n], rel)

    def read_css(self, rel: str, text: str) -> None:
        self.files["js"] += 1
        self._add("js", filter(None, (npm_package(m.group(1)) for m in _CSS.finditer(text))), rel)

    def _words(self, text: str, where: str) -> None:
        """Every word in a config file or a script line, and the package each would name:
        tools load plugins by a string, a bare key or a command."""
        for m in _WORD.finditer(text):
            word = m.group(0).lower()
            self._build((word, npm_package(word)), where)

    def read_package_json(self, rel: str, text: str) -> None:
        try:
            doc = json.loads(text)
        except ValueError:
            return
        if not isinstance(doc, dict):
            return
        for key in _DEP_KEYS:
            if isinstance(doc.get(key), dict):
                self.declared |= {str(n).lower() for n in doc[key]}
        scripts = doc.get("scripts")
        if isinstance(scripts, dict):
            self._words(" ".join(str(v) for v in scripts.values()), f"{rel} scripts")
        for key in _PKG_TOOL_KEYS:
            if key in doc:
                self._words(json.dumps(doc[key]), f"{rel} {key}")

    def read_lock(self, path: Path) -> None:
        """Which packages need which, from package-lock.json: a package nothing imports may be
        there because one the code does import asks for it by name (react-dom for next)."""
        try:
            if path.stat().st_size > MAX_LOCK_BYTES:
                return
            with path.open(encoding="utf-8") as fh:
                packages = json.load(fh).get("packages") or {}
            for key, entry in packages.items():
                parent = key.rsplit("node_modules/", 1)[-1].lower()
                for peer in (entry.get("peerDependencies") or {}) if parent else ():
                    self.peers.setdefault(str(peer).lower(), set()).add(parent)
        except (OSError, ValueError, AttributeError):
            return

    def read_py(self, rel: str, text: str) -> None:
        self.files["py"] += 1
        names: set[str] = set()
        mods = [m.group(1) for m in _PY_BY_NAME.finditer(text)]
        for m in _PY.finditer(text):
            if m.group(1):
                mods.append(m.group(1))
            else:
                mods += [part.split()[0] for part in m.group(2).split(",") if part.strip()]
        for mod in mods:
            bits = mod.lower().split(".")
            names |= {".".join(bits[:n]) for n in range(1, min(len(bits), 3) + 1)}
        self._add("py", names, rel)

    def read_rs(self, rel: str, text: str) -> None:
        self.files["rs"] += 1
        self._add("rs", code_reach_rust.names(text), rel)

    def read_go(self, rel: str, text: str) -> None:
        self.files["go"] += 1
        names: set[str] = set()
        for m in _GO.finditer(text):
            bits = m.group(1).lower().split("/")
            names |= {"/".join(bits[:n]) for n in range(2, len(bits) + 1)}
        self._add("go", names, rel)

    def read_cargo(self, text: str) -> None:
        self.crates |= code_reach_rust.cargo_crates(text)

    def read_cargo_lock(self, path: Path) -> None:
        users, own = code_reach_rust.lock_graph(path, MAX_LOCK_BYTES)
        self.own_crates |= own
        for crate, parents in users.items():
            self.crate_users.setdefault(crate, set()).update(parents)

    def _crate_listed(self, name: str) -> bool:
        """A crate the app asks for itself: a Cargo.toml lists it, or Cargo.lock has it right
        under one of the repo's own packages."""
        return name in self.crates or bool(self.crate_users.get(name, set()) & self.own_crates)

    def _crate_used(self, name: str) -> bool:
        """A crate the app asks for itself, or one a Rust file names."""
        named = (name.replace("-", "_"), self.crates.get(name, ""))
        return self._crate_listed(name) or any(n in self.seen["rs"] for n in named if n)

    def _crate_user(self, name: str) -> str | None:
        """A crate the app uses that needs this one, directly or through others; None when no
        Cargo.lock shows one."""
        todo, done = sorted(self.crate_users.get(name, ())), {name}
        while todo:
            parent = todo.pop(0)
            if parent in done:
                continue
            done.add(parent)
            if parent not in self.own_crates and self._crate_used(parent):
                return parent
            todo += sorted(self.crate_users.get(parent, ()))
        return None

    # --- answering ---------------------------------------------------------------------------

    def imports_go(self, paths: Iterable[str]) -> bool:
        """Whether a Go file imports one of these packages, or something below one."""
        return any(p.lower() in self.seen["go"] for p in paths)

    def _imported(self, lang: str, names: Iterable[str]) -> dict[str, Any] | None:
        hits = [self.seen[lang][n] for n in names if n in self.seen[lang]]
        if not hits:
            return None
        files = list(dict.fromkeys(f for hit in hits for f in hit[1]))[:PLACES]
        count = max(max(hit[0] for hit in hits), len(files))
        return {"code_use": IMPORTED, "imported_files": count, "imported_in": files}

    def _unknown(self, why: str, **more: Any) -> dict[str, Any]:
        return {"code_use": UNKNOWN, "code_use_why": why, **more}

    def _build_use(self, name: str) -> str | None:
        """Where the build names this npm package: itself, its command, or the short name tools
        accept for a plugin ("react" for eslint-plugin-react, "@babel/env" for the preset)."""
        short = re.sub(
            r"^(@[^/]+/)?(?:eslint-(?:config|plugin)|babel-(?:preset|plugin)|preset|plugin)-",
            r"\1",
            name,
        )
        scope = name.split("/")[0] if re.search(r"/(?:eslint-)?(?:plugin|config)$", name) else ""
        for cand in (name, *NPM_COMMANDS.get(name, ()), short, scope):
            if cand and cand in self.build:
                return self.build[cand]
        return None

    def use_of(self, ecosystem: str, package: str) -> dict[str, Any]:
        """The evidence for one package: code_use is imported, build, none or unknown."""
        lang = LANG_OF.get(ecosystem)
        name = package.lower()
        if lang is None or (ecosystem == "Go" and name in ("stdlib", "toolchain")):
            return self._unknown("this kind of package isn't read for imports")
        by_name: frozenset[str] = frozenset()
        known = True
        if lang == "js":
            names = [name]
            by_name = NPM_BY_NAME
        elif lang == "py":
            norm = re.sub(r"[-_.]+", "_", name)
            table = [n.lower() for n in PY_IMPORT_NAMES.get(norm, ())]
            names = [*table, norm, norm.replace("_", ".")]
            known = bool(table) or norm in PY_SAME_NAME
            by_name, name = PY_BY_NAME, norm
        elif lang == "rs":
            names = [name.replace("-", "_"), self.crates.get(name, "")]
        else:
            names = [name]
        hit = self._imported(lang, names)
        if hit:
            return hit
        # Before the build: a tool's config can name a package the running app loads.
        if name in by_name:
            return self._unknown("it is the kind of package loaded by name when the app runs")
        if lang == "js":
            if name.startswith("@types/"):
                return {"code_use": BUILD, "build_use": "type definitions"}
            if _NATIVE.match(name):
                return self._unknown("a mobile app builds its native packages in with no import")
            needed = sorted(self.peers.get(name, ()))
            by_code = [p for p in needed if p in self.seen["js"]][:PLACES]
            if by_code:
                return self._unknown("a package your code imports needs it", needed_by=by_code)
            where = self._build_use(name)
            if where:
                return {"code_use": BUILD, "build_use": where}
            for parent in needed:
                where = self._build_use(parent)
                if where:
                    return {"code_use": BUILD, "build_use": where, "needed_by": [parent]}
        if not self.files[lang]:
            return self._unknown(f"no {LANG_WORDS[lang]} files were read")
        if not known:
            return self._unknown("the name it is imported under isn't known")
        if lang == "rs" and self._crate_listed(name):
            return self._unknown("Cargo.toml lists it, and no file names it")
        user = self._crate_user(name) if lang == "rs" else None
        if user:
            # Built into the app through a crate it uses: "nothing imports it" would be wrong.
            return self._unknown(THROUGH_CRATE, needed_by=[user])
        if self.capped:
            return self._unknown(f"only the first {MAX_FILES:,} source files were read")
        return {"code_use": NONE}


def _text(path: Path) -> str | None:
    """The file as text; None for one too big or bundled (a long start with no line break)."""
    with path.open("rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES or (len(raw) >= 4096 and b"\n" not in raw[:4096]):
        return None
    return raw.decode("utf-8", "replace")


def read(root: Path, include: list[str], exclude: list[str]) -> Reach:
    """One pass over the repo's own source. Folders of installed packages, files outside the
    app's repo scope (build output and tests by default), bundled files and symlinks are left
    out, as in the rest of the code scan."""
    reach = Reach()
    read_files = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            config = bool(_CONFIG.fullmatch(name))
            lock = name in ("package-lock.json", "Cargo.lock")
            ext = os.path.splitext(name)[1].lower()
            source = ext in (*JS_EXT, *CSS_EXT, ".py", ".rs", ".go")
            if not (config or lock or name in ("package.json", "Cargo.toml")) and (
                not source or name.endswith(SKIP_SUFFIXES)
            ):
                continue
            path = Path(folder) / name
            rel = path.relative_to(root).as_posix()
            if not (storable(rel) and path_in_scope(rel, include, exclude)):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            if lock:
                reach.read_cargo_lock(path) if name == "Cargo.lock" else reach.read_lock(path)
                continue
            if read_files >= MAX_FILES:
                reach.capped = True
                return reach
            text = _text(path)
            read_files += 1
            if text is None:
                continue
            if name == "package.json":
                reach.read_package_json(rel, text)
            elif name == "Cargo.toml":
                reach.read_cargo(text)
            elif config or ext in JS_EXT:
                reach.read_js(rel, text, config)
            elif ext in CSS_EXT:
                reach.read_css(rel, text)
            elif ext == ".py":
                reach.read_py(rel, text)
            elif ext == ".rs":
                reach.read_rs(rel, text)
            else:
                reach.read_go(rel, text)
    return reach


def scan(root: Path, include: list[str], exclude: list[str]) -> tuple[Reach | None, str]:
    """The pass, and what happened, for the scanners list. A problem never fails the code scan:
    with no answer, no package finding changes."""
    try:
        reach = read(root, include, exclude)
    except (OSError, ValueError, RecursionError, AttributeError, TypeError) as exc:
        # A repo is outside input: a manifest of an unexpected shape must not fail the scan.
        return None, f"failed: {str(exc)[:200]}"
    total = sum(reach.files.values())
    cut = f"; stopped at {MAX_FILES:,} files" if reach.capped else ""
    return reach, f"ran: {total:,} source file{'' if total == 1 else 's'} read{cut}"


CAPPED = "nothing in the app's code imports it, not on the KEV list, not likely to be attacked"
OTHER_PART = "your code doesn't import the package the advisory names"
LOWER = {Severity.critical: Severity.medium, Severity.medium: Severity.info}


def note(use: dict[str, Any], indirect: bool, declared: bool) -> str:
    """The sentence added to the finding's summary; "" when we couldn't tell."""
    kind = use["code_use"]
    if kind == IMPORTED and use.get("lowered") == OTHER_PART:
        return (
            f" Your code imports this module, but not the package the advisory is about "
            f"({use['advisory_packages'][0]}); a package you depend on still might."
        )
    if kind == IMPORTED:
        n = use["imported_files"]
        return f" Your code imports this in {n} file{'' if n == 1 else 's'}."
    if kind == BUILD:
        return " Your code doesn't import it: only the build uses it."
    if kind == NONE:
        if indirect:
            return " Only used through another package: nothing in your code imports it."
        if declared:
            return " Installed, but nothing in your code imports it."
        return " Nothing in your code imports it."
    if use.get("needed_by"):
        return f" Your code doesn't import it, but {use['needed_by'][0]} needs it."
    return ""


def rank(findings: list[FindingIn], reach: Reach | None) -> list[FindingIn]:
    """Each package finding gets the answer in its evidence and a sentence in its summary. A
    hole in a package the code never imports (or only the build uses) is medium at most, unless
    it is on the KEV list, likely to be attacked (code_deps.likely_attacked) or the same version is
    on the live site.
    Nothing is raised, "couldn't tell" changes nothing, and the KEV finding keeps its rating."""
    if reach is None:
        return findings
    exploited = {f.location for f in findings if f.check_id == "code.exploited"}
    out = []
    for f in findings:
        ev = f.evidence or {}
        if f.check_id not in ("code.dependency", "code.exploited") or "package" not in ev:
            out.append(f)
            continue
        if "placeholder" in (ev.get("notice") or []):
            out.append(f)  # npm's empty placeholder: an import of that name is not this package
            continue
        package = str(ev["package"])
        use = reach.use_of(str(ev.get("ecosystem") or ""), package)
        sev = f.severity
        quiet = (
            f.check_id == "code.dependency"
            and f.location not in exploited
            and not ev.get("on_live_site")
            and not likely_attacked(ev)
        )
        # A crate reached only through another crate keeps the cap it had as "not imported".
        indirect = use["code_use"] in (NONE, BUILD) or use.get("code_use_why") == THROUGH_CRATE
        if indirect and quiet and sev == Severity.critical:
            sev = Severity.medium
            use["capped"] = CAPPED
        # A Go advisory that names the packages it is about: the code imports the module, but
        # none of those. One step lower, and said; a dependency of the app may still import one.
        named = [str(n) for n in ev.get("advisory_packages") or []]
        if use["code_use"] == IMPORTED and named and not reach.imports_go(named):
            use |= {"lowered": OTHER_PART, "advisory_packages": named}
            # Go's call check (code_deps) answers the same question better: no second step.
            if quiet and not ev.get("call_check"):
                sev = LOWER.get(sev, sev)
        declared = ev.get("ecosystem") == "npm" and package.lower() in reach.declared
        summary = (f.summary or "") + note(use, bool(ev.get("indirect")), declared)
        ev = {**ev, **use, **rated_at_most(ev, sev)}
        out.append(
            f.model_copy(update={"severity": sev, "summary": summary.strip(), "evidence": ev})
        )
    return out
