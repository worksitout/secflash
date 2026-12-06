"""Plain http and development settings left on in a mobile app, read as text. Plain http: Android's
usesCleartextTraffic and a network security config that allows it for a real host, iOS
NSAllowsArbitraryLoads, Expo's usesCleartextTraffic and NSAllowsArbitraryLoads, and an http API
address that isn't a local one. Debug or dev: android:debuggable, a release build type with
debuggable on, a localhost or staging address as a default value, and (Capacitor, Ionic) source
maps that ship inside the app. Files of a debug source set, tests and examples are left out.
Misses an address built from pieces and settings applied by a build script.
Uses: json, re, worker.jobs.code_mobile (files, project, secrets), worker.jobs.code_rules.
Used by: worker.jobs.code_mobile.
"""

import json
import re
from urllib.parse import urlsplit

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_mobile.secrets import PUBLIC
from worker.jobs.code_rules import browserkeys
from worker.jobs.code_rules.model import Place

CLEARTEXT = "cleartext"
DEBUG = "debug_release"
_DEBUG_DIR = re.compile(r"/(?:debug|androidTest|test|dev)/")
_LOCAL = re.compile(
    r"^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\[?::1\]?|[\w.-]+\.(?:local|localhost|test|internal)"
    r"|[\w-]+)$"  # a bare name such as "api" or "backend" is a local network name
)
_NAMESPACES = (
    "www.w3.org",
    "schemas.android.com",
    "schemas.microsoft.com",
    "ns.adobe.com",
    "www.apple.com",
    "java.sun.com",
    "xmlpull.org",
    "purl.org",
    "example.com",
    "example.org",
    "example.net",
)
_DEV_LABELS = {
    "staging", "stage", "stg", "dev", "develop", "development", "sandbox", "test", "testing",
    "qa", "uat", "ngrok", "preprod", "localhost",
}  # fmt: skip
_API_LINE = re.compile(r"(?i)api|base_?ur|backend|endpoint|server_?ur|fetch\(|axios|dio\(|http\.")
_GUARD = re.compile(
    r"__DEV__|kDebugMode|kReleaseMode|dart\.vm\.product|isDevelopment|NODE_ENV|\bisDev\b|assert\(|"
    r"isDebug"
)
_URL = re.compile(r"""['"`](https?://[^'"`\s]+)['"`]""")
_ENV_LINE = re.compile(
    rf"^\s*(?:export\s+)?({PUBLIC}[A-Z0-9_]*(?:URL|URI|HOST|ENDPOINT)\w*)\s*=\s*(.+?)\s*$"
)
_NSC_BLOCK = re.compile(
    r"<(base-config|domain-config)\b[^>]*cleartextTrafficPermitted\s*=\s*\"true\"[^>]*>(.*?)</\1>",
    re.S,
)
_DOMAIN = re.compile(r"<domain\b[^>]*>\s*([^<\s]+)\s*</domain>")


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def local(host: str) -> bool:
    return bool(_LOCAL.match(host)) or host == "10.0.2.2"


def _plain_http(url: str) -> bool:
    host = _host(url)
    return (
        url.lower().startswith("http://")
        and bool(host)
        and not local(host)
        and not host.endswith(_NAMESPACES)
        and "." in host
    )


def _dev_address(url: str) -> bool:
    host = _host(url)
    return bool(host) and (
        host in ("localhost", "10.0.2.2", "127.0.0.1")
        or bool(set(re.split(r"[.\-]", host)) & _DEV_LABELS)
    )


def _block(text: str, start: int) -> str:
    """The text of the {...} block whose opening brace is at or after start."""
    i = text.find("{", start)
    if i < 0:
        return ""
    depth = 0
    for j in range(i, len(text)):
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        if depth == 0:
            return text[i : j + 1]
    return text[i:]


def _native(rel: str, text: str, proj: Project) -> list[Place]:
    name = files.base(rel)
    out: list[Place] = []
    if _DEBUG_DIR.search(f"/{rel}"):
        return out
    if name == "AndroidManifest.xml":
        for rx, kind, what, sev in (
            (r'android:usesCleartextTraffic\s*=\s*"true"', CLEARTEXT,
             "AndroidManifest.xml allows plain http (usesCleartextTraffic)", Severity.medium),
            (r'android:debuggable\s*=\s*"true"', DEBUG,
             "AndroidManifest.xml sets android:debuggable to true", Severity.medium),
        ):  # fmt: skip
            if m := re.search(rx, text):
                out.append(Place(kind, rel, files.line_of(text, m.start()), what, sev))
    elif name == "Info.plist":
        m = re.search(r"<key>NSAllowsArbitraryLoads</key>\s*<true\s*/>", text)
        if m:
            what = "Info.plist turns off App Transport Security (NSAllowsArbitraryLoads)"
            out.append(Place(CLEARTEXT, rel, files.line_of(text, m.start()), what, Severity.medium))
    elif rel.endswith(".xml") and "<network-security-config" in text:
        for m in _NSC_BLOCK.finditer(text):
            hosts = _DOMAIN.findall(m.group(2))
            if m.group(1) == "base-config" or any(not local(h.lower()) for h in hosts):
                what = f"{name} allows plain http for a real host"
                out.append(
                    Place(CLEARTEXT, rel, files.line_of(text, m.start()), what, Severity.medium)
                )
    elif name in ("build.gradle", "build.gradle.kts"):
        for m in re.finditer(r"""\brelease\b\s*(?:\(\s*\)\s*)?\{""", text):
            body = _block(text, m.start())
            if re.search(r"\b(?:is)?[dD]ebuggable\s*(?:=\s*)?true\b", body):
                what = f"{name} turns debuggable on for the release build type"
                out.append(Place(DEBUG, rel, files.line_of(text, m.start()), what, Severity.medium))
    return out


def _expo_config(rel: str, text: str) -> list[Place]:
    out = []
    for rx, what in (
        (
            r"""['"]?usesCleartextTraffic['"]?\s*:\s*true""",
            "the Expo config allows plain http (usesCleartextTraffic)",
        ),
        (
            r"""['"]?NSAllowsArbitraryLoads['"]?\s*:\s*true""",
            "the Expo config turns off App Transport Security",
        ),
    ):
        if m := re.search(rx, text):
            out.append(Place(CLEARTEXT, rel, files.line_of(text, m.start()), what, Severity.medium))
    return out


def _addresses(rel: str, text: str) -> list[Place]:
    clean = browserkeys.strip_comments(text)
    lines = clean.splitlines()
    out = []
    for n, line in enumerate(lines, 1):
        if not _API_LINE.search(line):
            continue
        for m in _URL.finditer(line):
            url = m.group(1)
            if _plain_http(url):
                what = f"an API address uses plain http ({_host(url)})"
                out.append(Place(CLEARTEXT, rel, n, what, Severity.medium))
            if _dev_address(url):
                near = "\n".join(lines[max(0, n - 4) : n + 3])
                if not _GUARD.search(near):
                    what = f"a development address ({_host(url)}) is a default"
                    out.append(Place(DEBUG, rel, n, what, Severity.info))
    return out


def _env(rel: str, text: str) -> list[Place]:
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        m = _ENV_LINE.match(raw)
        if m and _plain_http(m.group(2).strip("'\"")):
            what = f"{m.group(1)} uses plain http"
            out.append(Place(CLEARTEXT, rel, n, what, Severity.medium))
    return out


def _sourcemaps(rel: str, text: str) -> list[Place]:
    name = files.base(rel)
    if name.startswith("vite.config.") and (
        m := re.search(r"sourcemap\s*:\s*(?:true|['\"]inline['\"])", text)
    ):
        what = "the build is set to write source maps into the app's web files"
        return [Place(DEBUG, rel, files.line_of(text, m.start()), what, Severity.info)]
    if name == "angular.json":
        try:
            data = json.loads(text)
        except ValueError:
            return []
        for proj in (data.get("projects") or {}).values():
            prod = (
                ((proj.get("architect") or {}).get("build") or {}).get("configurations") or {}
            ).get("production") or {}
            sm = prod.get("sourceMap")
            if sm is True or (isinstance(sm, dict) and sm.get("scripts") is True):
                what = "the production build writes source maps into the app's web files"
                key = re.search(r'"sourceMap"', text)
                return [
                    Place(
                        DEBUG,
                        rel,
                        files.line_of(text, key.start()) if key else 0,
                        what,
                        Severity.info,
                    )
                ]
    return []


def check(repo: files.Repo, proj: Project) -> list[Place]:
    out: list[Place] = []
    for rel in repo.paths:
        if not proj.owns(rel) or files.is_test(rel):
            continue
        name = files.base(rel)
        env = bool(re.search(r"(?:^|/)\.env(?:\.[\w.-]+)?$", rel))
        native = name in ("AndroidManifest.xml", "Info.plist", "build.gradle", "build.gradle.kts")
        netcfg = "/res/xml/" in f"/{rel}" and rel.endswith(".xml")
        expo = proj.framework == "Expo" and bool(re.fullmatch(r"app\.(?:json|config\.\w+)", name))
        web = proj.framework in ("Capacitor", "Ionic") and (
            name.startswith("vite.config.") or name == "angular.json"
        )
        code = rel.endswith(files.SOURCE_EXTS)
        if not (env or native or netcfg or expo or web or code):
            continue
        text = repo.read(rel)
        if not text:
            continue
        if native or netcfg:
            out += _native(rel, text, proj)
        if expo:
            out += _expo_config(rel, text)
        if env:
            out += _env(rel, text)
        if code:
            out += _addresses(rel, text)
        if web:
            out += _sourcemaps(rel, text)
    return list(dict.fromkeys(out))
