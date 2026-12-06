"""Web view risks, obvious cases only, read as text. React Native: a WebView that loads an address
taken from a route parameter, a link or the deep-link hooks, or one with originWhitelist ['*']
while the app injects JavaScript into it. Flutter: webview_flutter with JavaScript unrestricted
that loads Uri.parse() of a query parameter, route argument or incoming link. A file that checks
the host against a list (allowed hosts, new URL(), a startsWith on https) is left alone. Misses an
address handed over through several files and every web view this scan can't tell from a link.
Uses: re, worker.jobs.code_mobile (files, project), worker.jobs.code_rules.
Used by: worker.jobs.code_mobile.
"""

import re

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_rules import browserkeys
from worker.jobs.code_rules.model import Place

KIND = "webview"
_TAINT = (
    r"searchParams|useLocalSearchParams|useSearchParams|route\.params|\bparams\b|useURL|"
    r"Linking\.|deepLink|initialURL|queryParameters|\.arguments|incomingLink|uriLinkStream"
)
_GUARD = re.compile(
    r"(?i)allowed(?:_?hosts|_?origins|list)|trusted(?:_?hosts)|ALLOWED_\w+|new URL\(|"
    r"startsWith\(\s*['\"]https?://|\.host\s*==|\.hostname\s*==|Uri\.parse\([^)]*\)\.host"
)
_URI = re.compile(r"source\s*=\s*\{\{\s*uri\s*:\s*([^}]+?)\s*\}\}")
_ORIGIN_ALL = re.compile(r"originWhitelist\s*=\s*\{\s*\[\s*['\"]\*['\"]")
_INJECT = re.compile(r"injectedJavaScript(?:BeforeContentLoaded)?\s*=")
_DART_LOAD = re.compile(r"loadRequest\(\s*Uri\.parse\(([^)]*)\)")


def _tainted(expr: str, clean: str) -> bool:
    if re.search(_TAINT, expr):
        return True
    ident = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", expr)
    if ident is None:
        return False
    name = re.escape(ident.group(1))
    decl = (
        rf"(?:const|let|var)\s+(?:\{{[^}}=]*\b{name}\b[^}}=]*\}}|{name})\s*=\s*[^;\n]*(?:{_TAINT})"
    )
    return bool(re.search(decl, clean))


def _react_native(rel: str, clean: str) -> list[Place]:
    if "<WebView" not in clean or _GUARD.search(clean):
        return []
    out = []
    for m in _URI.finditer(clean):
        if _tainted(m.group(1), clean):
            what = "a WebView loads an address that comes from a link or route parameter"
            out.append(Place(KIND, rel, files.line_of(clean, m.start()), what, Severity.medium))
    all_origins = _ORIGIN_ALL.search(clean)
    if all_origins and _INJECT.search(clean):
        what = "a WebView accepts any origin (originWhitelist '*') and has JavaScript injected"
        out.append(
            Place(KIND, rel, files.line_of(clean, all_origins.start()), what, Severity.medium)
        )
    return out


def _flutter(rel: str, clean: str) -> list[Place]:
    if "JavaScriptMode.unrestricted" not in clean or _GUARD.search(clean):
        return []
    out = []
    for m in _DART_LOAD.finditer(clean):
        if re.search(_TAINT, m.group(1)):
            what = "a web view with JavaScript on loads an address from a link or parameter"
            out.append(Place(KIND, rel, files.line_of(clean, m.start()), what, Severity.medium))
    return out


def check(repo: files.Repo, proj: Project) -> list[Place]:
    out: list[Place] = []
    for rel in repo.paths:
        if not proj.owns(rel) or files.is_test(rel) or not rel.endswith(files.SOURCE_EXTS):
            continue
        if proj.framework in ("Expo", "React Native") and not rel.endswith(".dart"):
            text = repo.read(rel)
            out += _react_native(rel, browserkeys.strip_comments(text)) if text else []
        elif proj.framework == "Flutter" and rel.endswith(".dart"):
            text = repo.read(rel)
            out += _flutter(rel, browserkeys.strip_comments(text)) if text else []
    return list(dict.fromkeys(out))
