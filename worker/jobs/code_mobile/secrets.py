"""A secret that ships inside a mobile app, read as text: a variable with a public prefix
(EXPO_PUBLIC_, VITE_...) whose name says secret or whose value has a known key shape, in an .env
file or in code; values react-native-config or @env read, Flutter's String.fromEnvironment and a
bundled .env, secrets in Capacitor's config and in Expo's `extra`. Also the Supabase service_role
key named in app code. A name says secret when it holds SECRET, SERVICE_ROLE, PRIVATE_KEY, STRIPE_SK
or an AI or mail provider's key name; Supabase anon keys, Stripe pk_ and the like are public by
design and never flagged. The value shape comes from the gitleaks rules the scan already uses
(worker.jobs.security.gitleaks); values are never stored, only the variable's name and the line.
Misses a secret fetched through a helper and values built at run time.
Uses: json, re, worker.jobs.security.gitleaks, worker.jobs.code_rules (browserkeys, model),
worker.jobs.code_mobile (files, project). Used by: worker.jobs.code_mobile.
"""

import json
import re
from typing import Any

from core.findings import Severity
from worker.jobs.code_mobile import files
from worker.jobs.code_mobile.project import Project
from worker.jobs.code_rules import browserkeys
from worker.jobs.code_rules.model import Place
from worker.jobs.security import gitleaks

SHIPPED = "shipped_secret"
SERVICE = "service_key_client"
PUBLIC = r"(?:EXPO_PUBLIC|VITE|REACT_APP|NEXT_PUBLIC|NG_APP|VUE_APP|PUBLIC)_"
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:SECRETS?|PRIVATE_?KEY|PRIVATE_?TOKEN|STRIPE_?SK|SK_?LIVE|SK_?TEST)(?:_|$)"
    r"|(?:OPENAI|ANTHROPIC|GEMINI|CLAUDE|OPENROUTER|MISTRAL|GROQ|DEEPSEEK|ELEVENLABS|REPLICATE"
    r"|PERPLEXITY|COHERE|SENDGRID|RESEND|MAILGUN|TWILIO)[A-Z0-9_]*(?:KEY|TOKEN|SECRET)"
)
_SERVICE_NAME = re.compile(r"(?:^|_)SERVICE_?ROLE")
_PUBLIC_NAME = re.compile(r"ANON|PUBLISHABLE|PUBLIC_?KEY|SITE_?KEY")
_PLACEHOLDER = re.compile(
    r"^(?:|changeme|change_me|x{3,}|\*{3,}|your[_ -].*|<.*>|\$\{.*\}|\$\(.*\)|example.*|"
    r"placeholder|"
    r"dummy|test|null|undefined|none|todo|tbd|\.\.\.)$",
    re.I,
)
_ENV_FILE = re.compile(r"(?:^|/)\.env(?:\.[\w.-]+)?$")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_PUBLIC_USE = re.compile(rf"\b({PUBLIC}[A-Z0-9_]+)\b")
_RN_CONFIG = re.compile(r"\bConfig\.([A-Z][A-Z0-9_]+)\b")
_AT_ENV = re.compile(r"import\s*\{([^}]*)\}\s*from\s*['\"]@env['\"]")
_DART_ENV = re.compile(
    r"String\.fromEnvironment\(\s*['\"]([A-Za-z0-9_]+)['\"]"
    r"(?:\s*,\s*defaultValue:\s*['\"]([^'\"]*)['\"])?"
)
_DOTENV = re.compile(r"dotenv\.env\[\s*['\"]([A-Za-z0-9_]+)['\"]\s*\]")
_KEY_VALUE = re.compile(r"""['"]?([A-Za-z][A-Za-z0-9_]*)['"]?\s*:\s*(['"])([^'"\n]{6,})\2""")
_KEY_ENV = re.compile(r"""['"]?([A-Za-z][A-Za-z0-9_]*)['"]?\s*:\s*process\.env\.([A-Z0-9_]+)""")
_SERVICE_CLIENT = re.compile(r"Supabase\.initialize\(|SupabaseClient\(")


def norm(name: str) -> str:
    """camelCase and kebab names as UPPER_SNAKE: openaiApiKey is OPENAI_API_KEY."""
    return re.sub(r"[^A-Za-z0-9]+", "_", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)).upper()


def secret_name(name: str) -> bool:
    n = norm(name)
    n = re.sub(rf"^{PUBLIC}", "", n)
    return (
        bool(_SECRET_NAME.search(n)) and not _PUBLIC_NAME.search(n) and not _SERVICE_NAME.search(n)
    )


def value_hit(line: str) -> str | None:
    """The gitleaks rule a line's value matches, unless that key is public by design (a Supabase
    anon key, Stripe pk_, a Google browser key). A service_role JWT is named "service_role"."""
    for hit in gitleaks.scan_text(line):
        if hit["public"]:
            continue
        jwt = hit.get("jwt")
        if jwt:
            if jwt["kind"] == "supabase_service_role":
                return "service_role"
            if jwt["kind"] in ("admin_token", "service_account"):
                return "jwt"
            continue
        return str(hit["rule"])
    return None


def _real(value: str) -> bool:
    return not _PLACEHOLDER.match(value.strip().strip("'\""))


def _env_ships(proj: Project, rel: str, pubspec: str) -> bool:
    """Whether every value in this .env file is built into the app."""
    if "react-native-config" in proj.deps or "react-native-dotenv" in proj.deps:
        return (rel.rsplit("/", 1)[0] if "/" in rel else "") == proj.root
    if proj.framework == "Flutter":
        asset = re.search(r"(?m)^\s*-\s*['\"]?(?:[\w./-]*/)?\.env['\"]?\s*$", pubspec)
        return bool(asset) and rel == proj.at(".env")
    return False


def _env_places(repo: files.Repo, proj: Project, rel: str, pubspec: str) -> list[Place]:
    text = repo.read(rel)
    if not text:
        return []
    all_ship = _env_ships(proj, rel, pubspec)
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        m = _ENV_LINE.match(raw)
        if not m or raw.lstrip().startswith("#"):
            continue
        name, value = m.group(1), m.group(2)
        if not _real(value) or not (all_ship or re.match(PUBLIC, name)):
            continue
        shape = value_hit(raw)
        if shape == "service_role":
            out.append(
                Place(SERVICE, rel, n, f"{name} holds a service_role key", Severity.critical)
            )
        elif secret_name(name) or shape:
            why = "its name says secret" if secret_name(name) else "its value looks like a key"
            out.append(
                Place(
                    SHIPPED,
                    rel,
                    n,
                    f"{name} in {files.base(rel)} is built into the app ({why})",
                    Severity.critical,
                )
            )
    return out


def _code_places(rel: str, text: str, proj: Project, dotenv_ships: bool) -> list[Place]:
    clean = browserkeys.strip_comments(text)
    out: list[Place] = []

    def add(name: str, offset: int, how: str, sev: Severity) -> None:
        out.append(Place(SHIPPED, rel, files.line_of(clean, offset), f"{name} {how}", sev))

    for m in _PUBLIC_USE.finditer(clean):
        if secret_name(m.group(1)):
            add(m.group(1), m.start(), "is copied into the app bundle", Severity.critical)
    for m in _RN_CONFIG.finditer(clean):
        if secret_name(m.group(1)):
            add(
                m.group(1), m.start(), "is read from the config built into the app", Severity.medium
            )
    for m in _AT_ENV.finditer(clean):
        for name in (n.strip().split(" as ")[0].strip() for n in m.group(1).split(",")):
            if name and secret_name(name):
                add(name, m.start(), "is read from the config built into the app", Severity.medium)
    for m in _DART_ENV.finditer(clean):
        name, default = m.group(1), m.group(2)
        if secret_name(name):
            sev = Severity.critical if default and _real(default) else Severity.medium
            add(name, m.start(), "is compiled into the app (--dart-define)", sev)
        elif (
            default
            and _real(default)
            and value_hit(f"{name}={default}") not in (None, "service_role")
        ):
            add(
                name, m.start(), "has a key-shaped default compiled into the app", Severity.critical
            )
    if dotenv_ships:
        for m in _DOTENV.finditer(clean):
            if secret_name(m.group(1)):
                add(
                    m.group(1),
                    m.start(),
                    "is read from a .env file bundled in the app",
                    Severity.medium,
                )
    return out


def _service_place(rel: str, text: str) -> Place | None:
    """The service_role key named in app code that builds a Supabase client (variables with a
    public prefix are SF-SEC-724's own rule and are left to it)."""
    if files.is_test(rel) or browserkeys._SERVER_DIR.search(f"/{rel}"):
        return None
    clean = browserkeys.strip_comments(text)
    if browserkeys._SERVER_ONLY.search(clean) or re.search(
        rf"\b{PUBLIC}[A-Z0-9_]*SERVICE_?ROLE", clean
    ):
        return None
    m = browserkeys._SERVICE.search(clean)
    if m is None or not (browserkeys._CLIENT_USE.search(clean) or _SERVICE_CLIENT.search(clean)):
        return None
    return Place(
        SERVICE,
        rel,
        files.line_of(clean, m.start()),
        "app code names the service_role key",
        Severity.critical,
    )


def _config_places(repo: files.Repo, proj: Project) -> list[Place]:
    """Secrets in Capacitor's config and in Expo's `extra`, which are copied into the app."""
    out: list[Place] = []
    for rel in repo.paths:
        if not proj.owns(rel):
            continue
        name = files.base(rel)
        text = None
        if name == "app.json" and proj.framework == "Expo":
            text = repo.read(rel)
            out += _extra_json(rel, text) if text else []
        elif re.fullmatch(r"app\.config\.(?:js|ts|cjs|mjs)", name) or re.fullmatch(
            r"capacitor\.config\.(?:ts|js|json)", name
        ):
            text = repo.read(rel)
            if text:
                out += _config_text(rel, browserkeys.strip_comments(text), name.startswith("app."))
    return out


def _extra_json(rel: str, text: str) -> list[Place]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    expo = data.get("expo", data) if isinstance(data, dict) else {}
    extra = expo.get("extra") if isinstance(expo, dict) else None
    out: list[Place] = []

    def walk(node: Any, trail: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{trail}.{k}" if trail else str(k))
        elif isinstance(node, str) and _real(node):
            leaf = trail.rsplit(".", 1)[-1]
            if secret_name(leaf) or value_hit(f"{leaf}={node}") not in (None, "service_role"):
                key = re.search(rf'"{re.escape(leaf)}"', text)
                line = files.line_of(text, key.start()) if key else 0
                out.append(
                    Place(
                        SHIPPED,
                        rel,
                        line,
                        f"extra.{trail} in app.json is built into the app",
                        Severity.critical,
                    )
                )

    walk(extra, "")
    return out


def _config_text(rel: str, clean: str, expo: bool) -> list[Place]:
    out: list[Place] = []
    where = "extra in the Expo config" if expo else "Capacitor's config"
    for m in _KEY_VALUE.finditer(clean):
        if secret_name(m.group(1)) and _real(m.group(3)):
            out.append(
                Place(
                    SHIPPED,
                    rel,
                    files.line_of(clean, m.start()),
                    f"{m.group(1)} in {where} is built into the app",
                    Severity.critical,
                )
            )
    for m in _KEY_ENV.finditer(clean):
        if secret_name(m.group(1)) or secret_name(m.group(2)):
            out.append(
                Place(
                    SHIPPED,
                    rel,
                    files.line_of(clean, m.start()),
                    f"{m.group(2)} in {where} is built into the app",
                    Severity.medium,
                )
            )
    return out


def check(repo: files.Repo, proj: Project) -> list[Place]:
    pubspec = (repo.read(proj.anchor) or "") if proj.framework == "Flutter" else ""
    dotenv_ships = proj.framework == "Flutter" and bool(re.search(r"\.env", pubspec))
    out = _config_places(repo, proj)
    for rel in repo.paths:
        if not proj.owns(rel) or files.is_test(rel):
            continue
        if _ENV_FILE.search(rel):
            out += _env_places(repo, proj, rel, pubspec)
        elif rel.endswith(files.SOURCE_EXTS):
            text = repo.read(rel)
            if not text:
                continue
            out += _code_places(rel, text, proj, dotenv_ships)
            svc = _service_place(rel, text)
            if svc:
                out.append(svc)
    return list(dict.fromkeys(out))
