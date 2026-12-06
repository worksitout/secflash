"""Page state scanning for the DOM exposure check: walks one decoded state blob (__NEXT_DATA__,
Redux, Apollo, Inertia, window globals...) for filled secret fields, other people's emails and
personal data, privileged role flags, internal addresses and tokens, using the research key-name
lists; also debug switches and unreleased feature flags. Keeps names and counts only (rule 18).
Uses: .leaks, .script_text (internal_hosts). Used by: worker.jobs.re_exposure.dom.
"""

import re
from typing import Any

from worker.jobs.re_exposure import leaks
from worker.jobs.re_exposure.script_text import internal_hosts

MAX_STATE = 1_000_000
MAX_LIST = 20
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_SECRETISH_NAME = re.compile(r"key|token|secret|passw|pwd|cred", re.I)
_NOT_SECRET_NAME = re.compile(r"(?:id|url|uri|name|type|path|label|title)$", re.I)
# Debug switches and dev environments (research debug_env), and feature-flag lists naming
# unreleased or internal features (research feature_flags).
_DEV_ENVS = {"development", "dev", "staging", "test", "qa", "local", "uat"}
_DEBUG: dict[str, set[str]] = {
    **{n: {"true"} for n in ("debug", "debugmode", "devmode", "testmode", "showerrors")},
    "environment": _DEV_ENVS,
    "env": _DEV_ENVS,
    "appenv": _DEV_ENVS,
    "nodeenv": {"development"},
    "loglevel": {"debug", "trace"},
}
_FLAG_CONTAINERS = {
    "featureflags",
    "flags",
    "features",
    "toggles",
    "experiments",
    "ldflags",
    "abtests",
}
_FLAG_WORDS = re.compile(
    r"beta|internal|unreleased|earlyaccess|preview|canary|staffonly|admin|experimental|hidden|"
    r"comingsoon|debug|dogfood|employeeonly"
)


def _secret_value(nk: str, key: str, v: str) -> bool:
    """A filled value under a field that, by its name or its look, holds a secret."""
    names = leaks.key_names()
    if nk in names["never"] or leaks.placeholder(v):
        return False
    if nk in names["secret"]:
        return True
    if nk == "appkey":
        return v.startswith("base64:")  # Laravel's APP_KEY
    if nk == "dsn":
        return "://" in v and "@" in v and ":" in v.split("://", 1)[1].split("@", 1)[0]
    if nk in names["secret_medium"]:
        return nk in ("salt", "hmac", "csrfsecret")
    return bool(
        _SECRETISH_NAME.search(key) and not _NOT_SECRET_NAME.search(key) and leaks.random_looking(v)
    )


def _debug(nk: str, v: Any) -> bool:
    want = _DEBUG.get(nk)
    return want is not None and str(v).lower() in want


def scan_value(data: Any, app_host: str = "", raw_for_keys: str = "") -> dict[str, Any] | None:
    """Sensitive content in one decoded state blob: secret fields, distinct emails, other
    personal data, privileged role fields, internal addresses and tokens (decoded); plus debug
    switches and unreleased feature flags, which alone only make it "debug". With raw_for_keys
    (the blob's text), also known key formats in its values, for runtime state js_checks never
    sees. Names and counts only. None when it holds nothing worth saying."""
    names = leaks.key_names()
    secrets: set[str] = set()
    roles: set[str] = set()
    internal: set[str] = set()
    debug: set[str] = set()
    flags: set[str] = set()
    emails: set[str] = set()
    pii: dict[str, set[int]] = {}
    tokens: list[dict[str, Any]] = []
    stack: list[tuple[Any, int, bool]] = [(data, 0, False)]
    while stack:
        node, depth, in_flags = stack.pop()
        if depth > 40:
            continue
        if isinstance(node, dict):
            for k, v in node.items():
                key = str(k)
                nk = leaks.norm(key)
                if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v):
                    sv = str(v)
                    if _secret_value(nk, key, sv):
                        secrets.add(key[:40])
                    elif nk in names["pii"] and nk not in ("email", "emailaddress"):
                        pii.setdefault(nk, set()).add(hash(sv.strip().lower()))
                    elif nk in names["internal"] and internal_hosts(sv, app_host):
                        internal.add(key[:40])
                if nk in names["role"] and leaks.privileged(v):
                    roles.add(key[:40])
                if _debug(nk, v):
                    debug.add(f"{key[:30]}={str(v).lower()[:12]}")
                if in_flags and _FLAG_WORDS.search(nk):
                    flags.add(key[:40])
                stack.append((v, depth + 1, in_flags or nk in _FLAG_CONTAINERS))
        elif isinstance(node, list):
            stack.extend((v, depth + 1, in_flags) for v in node[:5000])
        elif isinstance(node, str):
            if _EMAIL.match(node):
                emails.add(node.lower())
            elif leaks.JWT.fullmatch(node):
                v = leaks.jwt_verdict(node)
                if v and not v["public"]:
                    tokens.append({"kind": v["kind"], "tier": v["tier"], "claims": v["claims"]})
    # Personal data counts when it's sensitive on its own, or when more than one person's is here.
    people = {t: len(h) for t, h in pii.items() if t in leaks.SENSITIVE_PII or len(h) > 1}
    found = leaks.scan(raw_for_keys, "global") if raw_for_keys else []
    keys_found = [
        {k: h[k] for k in ("rule", "label", "masked", "tier")}
        for h in found
        if not h["public"] and h["rule"] != "jwt" and h["tier"] != "suspicious"
    ]
    public = [
        {k: h[k] for k in ("label", "masked", "where", "public")} for h in found if h["public"]
    ]
    sensitive = bool(
        secrets or roles or internal or len(emails) > 1 or tokens or people or keys_found
    )
    if not (sensitive or debug or flags or public):
        return None
    out: dict[str, Any] = {
        "sensitive": sensitive,
        "secret_fields": sorted(secrets)[:MAX_LIST],
        "role_fields": sorted(roles)[:MAX_LIST],
        "emails": len(emails),
        "tokens": len(tokens),
    }
    if tokens:
        out["token_kinds"] = sorted({t["kind"] for t in tokens})
        out["token_tier"] = leaks.worst([t["tier"] for t in tokens])
    if people:
        out["personal_data"] = dict(sorted(people.items())[:MAX_LIST])
    if internal:
        out["internal_fields"] = sorted(internal)[:MAX_LIST]
    if keys_found:
        out["keys"] = keys_found
    if public:
        out["public_keys"] = public
    if debug:
        out["debug"] = sorted(debug)[:MAX_LIST]
    if flags:
        out["flags"] = sorted(flags)[:MAX_LIST]
    return out
