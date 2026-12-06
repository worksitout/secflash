"""Which files of a cloned repo are source for the pattern scan: the language of a file by its
ending, or a shell script with no ending by its #! line (the view files only our own rules read,
and the languages and template files no tool
reads, to be named as not checked), and what
is left out before any tool sees it (generated and minified files, C# a tool wrote, a C or C++
library in a third-party folder or by its well-known file name, someone else's JS library
copied into the repo: a released build, a jQuery plugin, a file in a folder of static files
that opens with another project's licence, is packed (a few very long lines) or sits in its fonts
folder (an icon font's helper script)). Also which files are database migrations, and the
walk over the clone, which never follows a symlinked folder or enters an excluded one, and the
count of files read per folder (two levels down) that the Visuals page sizes its blocks by.
Uses: core.repo_scope. Used by: worker.jobs.code_patterns (tools collect, __init__ stats),
worker.jobs.code_reach.
"""

import os
import re
from collections.abc import Iterator
from pathlib import Path

from core.repo_scope import path_in_scope

LANGS = {
    "python": (".py",),
    "js": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
    "go": (".go",),
    # Single-file components: only ESLint reads them (their <script> blocks, through
    # infra/code-patterns/eslint/sfc.mjs). Opengrep has no Svelte and refuses Vue.
    "sfc": (".vue", ".svelte"),
    # Only Opengrep reads these three (our own rules): request data followed to a dangerous call.
    "ruby": (".rb", ".rake"),
    "php": (".php",),
    "elixir": (".ex", ".exs"),
    # Server code: our own line rules (own_jvm.py) and Opengrep (our java-* and kt-* rules) read
    # these two. An Android app's source is also read by the mobile check.
    "java": (".java", ".kt"),
    # Only our own line rules read C# (own_dotnet.py): switches and text built into a call.
    "csharp": (".cs",),
    # Opengrep follows request data through Rust (our own rs-* rules); our own line rules read
    # its switches (own_rust.py).
    "rust": (".rs",),
    # Opengrep follows request data through Dart, Scala and Lua (our own dart-*, scala-* and
    # lua-* rules); our own line rules read their switches (own_dart.py and the others).
    "dart": (".dart",),
    "scala": (".scala", ".sc"),
    "lua": (".lua",),
    # Only our own line rules read shell scripts (own_shell.py).
    "shell": (".sh", ".bash", ".zsh", ".ksh"),
    # Only our own line rules read Perl (own_perl.py); a .cgi script is taken for Perl.
    "perl": (".pl", ".pm", ".cgi", ".psgi"),
    # C and C++: Opengrep follows request data (our own c-* rules), our own line rules read the
    # copies, formats and switches (own_c.py).
    "c": (".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".hh", ".hxx", ".ino"),
    # Solidity: only our own line rules read contracts (own_solidity.py).
    "solidity": (".sol",),
    # VB.NET: Opengrep follows request data (our own vb-* rules), our own line rules read its
    # switches (own_vbfs.py).
    "vb": (".vb",),
    # F#: only our own line rules read it (own_vbfs.py); Opengrep has no F# parser.
    "fsharp": (".fs", ".fsx"),
    # Clojure on the server (.cljs runs in the browser): only Opengrep reads it (clj-* rules).
    "clojure": (".clj", ".cljc"),
    # Salesforce Apex classes: Opengrep follows request data (apex-* rules), our own line rules
    # read sharing, object and field checks and keys (own_apex.py).
    "apex": (".cls",),
    # Swift: Opengrep follows request data through Vapor and Hummingbird (our own swift-* rules),
    # our own line rules read server switches and shell commands (own_swift.py); an iOS app's
    # Swift is also read by the mobile check. Groovy (Grails, Jenkinsfiles and pipeline
    # libraries) and PowerShell: only our own line rules (own_groovy.py, own_powershell.py).
    "swift": (".swift",),
    "groovy": (".groovy", ".gvy", ".gsh", "Jenkinsfile", ".jenkinsfile"),
    "powershell": (".ps1", ".psm1"),
    # Crystal (Kemal, Lucky, Amber) and R (Shiny, plumber): only Opengrep reads them (our own cr-*
    # and r-* rules).
    "crystal": (".cr",),
    "r": (".R", ".r"),
}
# Server-side templates that end in .php: a Blade file is HTML with {{ }} marks, which a PHP
# parser takes for plain text, so calling it PHP would claim a check that never happened.
TEMPLATE_SUFFIXES = (".blade.php",)
# Views our own line rules read for output that skips the template's escaping (own_views.py).
# Razor and Blazor views and Web Forms pages are read by own_razor.py, Phoenix's EEx, HEEx and
# LEEx templates by own_eex.py, Play's Twirl views by own_twirl.py and Grails GSP views by
# own_gsp.py.
VIEW_SUFFIXES = (
    *TEMPLATE_SUFFIXES, ".erb", ".twig", ".haml", ".slim",
    ".cshtml", ".razor", ".aspx", ".ascx", ".master", ".html.eex", ".heex", ".leex",
    ".page", ".component", ".cmp",  # Visualforce and Aura (own_visualforce.py)
    ".scala.html", ".gsp", ".jelly",
)  # fmt: skip
# Jinja and Django templates (own_views.py): by their own endings, or HTML in a templates folder.
_JINJA_VIEW = re.compile(r"\.(?:jinja2?|j2)$|/templates/[^\n]*\.(?:html?|djhtml)$")
# Source languages no pattern tool reads, by file ending: counted, so the scan can say it did not
# look at them (a clean result must not read as "checked").
OTHER_LANGS: dict[str, tuple[str, ...]] = {}
SKIP_SUFFIXES = (
    ".min.js", "-min.js", ".bundle.js", ".d.ts", "_test.go", ".pb.go",
    # C# written by a tool: designer files, source generators, the EF model snapshot.
    ".Designer.cs", ".designer.cs", ".g.cs", ".g.i.cs", ".generated.cs", "ModelSnapshot.cs",
    # Dart written by build_runner, freezed, mockito and protoc.
    ".g.dart", ".freezed.dart", ".mocks.dart", ".pb.dart", ".pbgrpc.dart",
)  # fmt: skip
_BANNER = re.compile(rb"/\*!(?:[^*]|\*(?!/))*?\d+\.\d+\.\d+")
_UMD = re.compile(rb"typeof\s+define\s*===?\s*['\"]function['\"]\s*&&\s*define\.amd")
_JQUERY_FILE = re.compile(r"/jquery(?:[.-][\w.-]*)?\.js$")
# Where web frameworks keep files that are served as they are, third-party ones among them.
_STATIC_FOLDER = re.compile(
    r"/(?:public|static|assets|wwwroot|vendor|vendors|third[-_]?party|bower_components"
    r"|javascripts)/"
)
# A font kit's own folder inside the static files: a script there is the kit's helper (an IE7
# icon polyfill), not the app's code.
_FONTS_FOLDER = re.compile(r"/fonts?/")
HEAD_BYTES = 4096  # read from the top of each file to judge it
PACKED_BREAKS = 10  # line breaks in a full head: fewer is 400 characters a line, made by a tool
# A first comment that names a licence or a copyright holder.
_LICENCE_HEAD = re.compile(
    rb"\s*(?:/\*(?:[^*]|\*(?!/))*?|(?://[^\n]*\n\s*)*?//[^\n]*?)"
    rb"(?:@license|@preserve|[Ll]icen[sc]ed under|[Rr]eleased under|MIT [Ll]icen[sc]e"
    rb"|Apache [Ll]icen[sc]e|BSD [Ll]icen[sc]e|GPL|[Cc]opyright \(c\)|\(c\) ?\d{4}|\xc2\xa9)"
)
_MIGRATION = re.compile(
    r"/(?:migrations|migrate|db/migrate|alembic/versions|database/migrations)/"
    r"|/versions/[0-9a-f_]+[^/]*\.py$|\.migration\.[cm]?[jt]s$"
)


def language(name: str) -> str | None:
    if name.endswith(SKIP_SUFFIXES) or name.endswith(TEMPLATE_SUFFIXES):
        return None
    for lang, exts in LANGS.items():
        if name.endswith(exts):
            return lang
    return None


# A shell script with no file ending (bin/dokku, git hooks, plugin commands): its first line names
# a shell, directly or through env.
_SHELL_SHEBANG = re.compile(
    rb"#![ \t]*(?:/usr)?(?:/local)?/bin/(?:env[ \t]+(?:-\S+[ \t]+)*)?(?:ba|z|k|da|a)?sh"
    rb"(?:[ \t\r\n]|$)"
)
SHEBANG_BYTES = 128


def script_language(root: Path, rel: str) -> str | None:
    """ "shell" for a file with no ending whose first line is a shell's #! line; None otherwise.
    Only the first bytes are read, and only of a plain file with no dot in its name."""
    if "." in rel.rsplit("/", 1)[-1]:
        return None
    path = root / rel
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as fh:
            head = fh.read(SHEBANG_BYTES)
    except OSError:
        return None
    return "shell" if _SHELL_SHEBANG.match(head) else None


def view_file(name: str) -> bool:
    """An ERB, Haml, Slim, Blade, Twig, Jinja, Django, Razor or Web Forms view: read by our own
    line rules only. A Jinja or Django template is an .html file in a templates folder."""
    return name.endswith(VIEW_SUFFIXES) or bool(_JINJA_VIEW.search("/" + name))


def other_language(name: str) -> str | None:
    """The name of a source language no pattern tool reads, or None."""
    for lang, exts in OTHER_LANGS.items():
        if name.endswith(exts):
            return lang
    return None


def head_of(path: Path) -> bytes:
    with path.open("rb") as fh:
        return fh.read(HEAD_BYTES)


def minified(head: bytes) -> bool:
    """A long first stretch with no line break: bundled or generated, not hand-written."""
    return len(head) == HEAD_BYTES and b"\n" not in head


def vendored(head: bytes, rel: str = "") -> bool:
    """Someone else's JS library copied into the repo: a released build (it opens with a
    `/*! name 1.2.3` banner or the wrapper that loads it under AMD, CommonJS or a global), a
    jQuery file by its name, or a file in a folder of static files whose first comment carries
    another project's licence, that is packed (a full head with a handful of line breaks: a
    library's build, with no banner) or that sits in a fonts folder there."""
    if _BANNER.search(head) or _UMD.search(head):
        return True
    path = "/" + rel.lower()
    if _JQUERY_FILE.search(path):
        return True
    if not _STATIC_FOLDER.search(path):
        return False
    packed = len(head) == HEAD_BYTES and head.count(b"\n") <= PACKED_BREAKS
    return bool(_LICENCE_HEAD.match(head) or packed or _FONTS_FOLDER.search(path))


# Someone else's C or C++ library copied into the repo: a folder kept for such code, or a
# single-file library by its well-known name. Its holes are for its own project to fix.
_C_VENDOR_FOLDER = re.compile(
    r"(?:^|/)(?:third[-_]?party|thirdparty|3rdparty|vendor|vendors|deps|external|extern|contrib"
    r"|subprojects)/"
)
_C_LIBRARY_FILE = re.compile(
    r"(?:^|/)(?:httplib\.h|json\.hpp|catch(?:_amalgamated)?\.hpp|doctest\.h|sqlite3(?:ext)?\.[ch]"
    r"|stb_\w+\.h|miniz\.[ch]|cJSON\.[ch]|mongoose\.[ch]|civetweb\.[ch]|picohttpparser\.[ch]"
    r"|uthash\.h|linenoise\.[ch]|lodepng\.(?:h|cpp)|tinyxml2?\.(?:h|cpp)|pugixml\.[ch]pp"
    r"|duktape\.[ch]|crow_all\.h|nanosvg\.h|imgui\w*\.(?:h|cpp))$"
)


def vendored_c(rel: str) -> bool:
    """A C or C++ file of a library copied into the repo (see above)."""
    path = "/" + rel
    return bool(_C_VENDOR_FOLDER.search(path.lower()) or _C_LIBRARY_FILE.search(path))


def migration(rel: str) -> bool:
    """A database migration: schema changes run once by the developer, with no visitor input."""
    return bool(_MIGRATION.search("/" + rel.lower()))


def walk(root: Path, exclude: list[str]) -> Iterator[str]:
    """Every file under root, repo-relative. Symlinked folders are never followed (they could
    point out of the clone); excluded folders are not walked at all."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d != ".git"
            and not os.path.islink(os.path.join(dirpath, d))
            and path_in_scope(rel_dir + d, [], exclude)
        )
        for name in sorted(filenames):
            yield rel_dir + name


def inside(root: Path, rel: str) -> bool:
    """A listed path that stays in the clone: no "..", no .git, no symlinked folder on the way."""
    parts = rel.split("/")
    if not rel or ".git" in parts or ".." in parts:
        return False
    return (root / rel).parent.resolve().is_relative_to(root.resolve())


MAX_FOLDERS = 300  # folders counted at most, the fullest kept


def folder_counts(files: Iterator[str] | list[str]) -> dict[str, int]:
    """Files read per folder, two levels down: "api" counts everything under api/, "api/routes"
    everything under api/routes/, "api/*" the files right inside api/, "/" the files at the top
    of the repo. Only the MAX_FOLDERS fullest are kept (a top folder before its subfolders when
    they tie), so the stored summary stays small."""
    counts: dict[str, int] = {}
    for rel in files:
        parts = rel.strip("/").split("/")
        if len(parts) == 1:
            counts["/"] = counts.get("/", 0) + 1
            continue
        top = parts[0]
        counts[top] = counts.get(top, 0) + 1
        sub = f"{top}/{parts[1]}" if len(parts) > 2 else f"{top}/*"
        counts[sub] = counts.get(sub, 0) + 1
    kept = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0].count("/"), kv[0]))
    return dict(sorted(kept[:MAX_FOLDERS]))
