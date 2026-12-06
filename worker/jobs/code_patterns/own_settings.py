"""SecFlash's own line rules that see a switch or a choice in the code rather than a path of
request data: an XML parser set to load outside entities, the cross-site request (CSRF) check
switched off or (Rails) never switched on, and MD5 or SHA-1 used on a password; in settings
files, Symfony's CSRF switch, a short secret in a committed .env (info in a development .env
outside the served files) and a folder listing switched on in nginx or Apache. Sign-in tokens
and their secrets are in own_jwt.py. Each rule is written from the language's and the
framework's own documentation; none comes from another scanner's rule set.
Uses: re, core.repo_scope (served_file), worker.jobs.secret_triage (is_placeholder), .own
(Check, Module), .own_follow (Source, Found), .own_text.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator
from dataclasses import replace

from core.repo_scope import served_file
from worker.jobs.code_patterns.own import Check, Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_text import close_of
from worker.jobs.secret_triage import is_placeholder


def _switches(rule: str, rx: re.Pattern[str], gate: re.Pattern[str] | None = None) -> Check:
    """A rule that fires wherever a pattern is in the code (not in a string or a comment)."""

    def check(src: Source) -> Iterator[Found]:
        if gate is not None and not gate.search(src.clean):
            return
        for m in rx.finditer(src.clean):
            if src.is_code(m.start()):
                yield src.found(rule, m.start())

    return check


# --- XML parsed with outside entities allowed -------------------------------------------------

_PY_XXE = re.compile(
    r"resolve_entities\s*=\s*True|setFeature\s*\(\s*[\w.]*feature_external_[gp]es\s*,\s*(?:True|1)"
    r"\s*\)|disable_entities\s*=\s*False"
)
_JS_XXE = re.compile(r"noent\s*:\s*true|\bXML_PARSE_NOENT\b")
_PHP_XXE = re.compile(
    r"libxml_disable_entity_loader\s*\(\s*(?:false|FALSE|0)\s*\)|(?<![\w$])LIBXML_NOENT\b"
    r"|->\s*substituteEntities\s*=\s*true"
)
_RB_XXE = re.compile(r"\.\s*noent\b|(?<![\w])NOENT\b|default_substitute_entities\s*=\s*true")

# --- the cross-site request check switched off ------------------------------------------------

_RB_CSRF = re.compile(
    r"skip_before_(?:action|filter)\s*\(?\s*:verify_authenticity_token\b[^\n]*"
    r"|(?<![\w.])skip_forgery_protection\b[^\n]*"
    r"|protect_from_forgery\s*\(?\s*(?:with:|:with\s*=>)\s*:(?P<null>null_session)\b[^\n]*"
    r"|allow_forgery_protection\s*=\s*false"
)
_RB_API = re.compile(r"ActionController::API|\bclass\s+Api::|\bmodule\s+Api\b|(?<![\w])API\b")
_RB_NARROWED = re.compile(r"\b(?:if|unless|only):|:(?:if|unless|only)\s*=>")
# Requests another service sends, which prove themselves with a signature or a state value.
_RB_SIGNED = re.compile(r"(?i)callback|webhook|omniauth|saml|oauth|hooks?\b|ipn")


# Rails switches the check on by itself only from the 5.2 defaults on; before that (or with no
# load_defaults line at all) the base controller has to call protect_from_forgery.
_RB_BASE = re.compile(r"class\s+ApplicationController\s*<\s*ActionController::Base\b")
_RB_DEFAULTS = re.compile(r"load_defaults\s*\(?\s*(?:(\d+)\.(\d+)|[A-Za-z])")
_RB_DEFAULT_ON = re.compile(r"default_protect_from_forgery\s*=\s*true")
_RB_MAYBE, _RB_APP = "own-rb-csrf-unset?", "own-rb-app-defaults"  # notes for the second pass


def _rb_unset(src: Source) -> Iterator[Found]:
    """The two halves of "the check was never switched on": the base controller without the
    call, and the app's config without the defaults that make the call for it."""
    root, _, rest = src.rel.rpartition("app/controllers/application_controller.rb")
    if not rest and src.rel.endswith("application_controller.rb"):
        base = _RB_BASE.search(src.bare)
        if base and "protect_from_forgery" not in src.bare:
            yield src.found(_RB_MAYBE, base.start(), tag=root)
    root, _, rest = src.rel.rpartition("config/application.rb")
    if not rest and src.rel.endswith("config/application.rb"):
        m = _RB_DEFAULTS.search(src.bare)
        on = _RB_DEFAULT_ON.search(src.bare) or (
            m is not None and (m.group(1) is None or (int(m.group(1)), int(m.group(2))) >= (5, 2))
        )
        yield Found(_RB_APP, 1, tag=f"{'on' if on else 'off'}:{root}")


def _rb_settle(by_file: dict[str, list[Found]]) -> None:
    """A base controller without protect_from_forgery is the hole only in an app whose config
    was read and does not load the defaults that switch the check on."""
    off = {
        f.tag[4:]
        for found in by_file.values()
        for f in found
        if f.rule == _RB_APP and f.tag.startswith("off:")
    }
    for found in by_file.values():
        kept = [
            replace(f, rule="own-rb-csrf-unset", tag="") if f.rule == _RB_MAYBE else f
            for f in found
            if f.rule != _RB_APP and (f.rule != _RB_MAYBE or f.tag in off)
        ]
        found[:] = kept


def _rb_csrf(src: Source) -> Iterator[Found]:
    yield from _rb_unset(src)
    if re.search(r"(?:^|/)api/|environments/test", src.rel) or _RB_API.search(src.bare):
        return  # an API answers to tokens, not to a browser's cookies
    if _RB_SIGNED.search(src.rel):
        return
    for m in _RB_CSRF.finditer(src.bare):
        above = src.window(src.line(m.start()), 30)
        owner = re.findall(r"class\s+[\w:]+", above)[-1:]
        if _RB_NARROWED.search(m.group(0)) or (owner and _RB_SIGNED.search(owner[0])):
            continue
        yield src.found("own-rb-csrf-null" if m.group("null") else "own-rb-csrf", m.start())


_PY_EXEMPT = re.compile(
    r"(?m)^([ \t]*)@(?:[\w.]+\.)?(?:csrf_exempt|method_decorator\s*\(\s*csrf_exempt)\b"
)
_PY_CHANGES = re.compile(
    r"request\s*\.\s*(?:POST|data|body|FILES)\b|\.\s*(?:save|delete|create|update|bulk_create"
    r"|set_password)\s*\(|method\s*==\s*['\"](?:POST|PUT|PATCH|DELETE)"
)
_PY_SIGNED = re.compile(r"(?i)signature|hmac|construct_event|webhook|verify_")
# The check only matters where the browser's cookie says who is asking.
_PY_SIGNED_IN = re.compile(
    r"request\s*\.\s*(?:user|session)\b|login_required|permission_required|staff_member_required"
    r"|LoginRequiredMixin"
)
_PY_MIDDLEWARE = re.compile(r"(?m)^MIDDLEWARE(?:_CLASSES)?\s*=\s*[\[(]")
_PY_FLASK_OFF = re.compile(
    r"(?:WTF_CSRF_ENABLED|WTF_CSRF_CHECK_DEFAULT)['\"]?\s*\]?\s*[=:]\s*False"
)


def _view_body(src: Source, line: int, indent: int) -> str:
    """The text of the view under a decorator on a line: up to the next thing that starts at the
    decorator's own depth."""
    out: list[str] = []
    inside = False
    for text in src.window(line, 0, 80, clean=True).splitlines()[1:]:
        depth = len(text.expandtabs(4)) - len(text.expandtabs(4).lstrip())
        if inside and text.strip() and depth <= indent:
            break
        inside = inside or bool(re.match(r"\s*(?:async\s+)?(?:def|class)\s", text))
        out.append(text)
    return "\n".join(out)


def _py_csrf(src: Source) -> Iterator[Found]:
    for m in _PY_EXEMPT.finditer(src.bare):
        line = src.line(m.start())
        body = _view_body(src, line, len(m.group(1).expandtabs(4)))
        signed_in = _PY_SIGNED_IN.search(body) or _PY_SIGNED_IN.search(src.window(line, 4))
        if signed_in and _PY_CHANGES.search(body) and not _PY_SIGNED.search(body):
            yield src.found("own-py-csrf-exempt", m.start())
    name = src.rel.rsplit("/", 1)[-1]
    if "settings" in src.rel and not re.search(r"test|local|dev", name):
        listed = _PY_MIDDLEWARE.search(src.bare)
        if listed and "CsrfViewMiddleware" not in src.clean and "SessionMiddleware" in src.clean:
            yield src.found("own-py-csrf-off", listed.start())
    for m in _PY_FLASK_OFF.finditer(src.clean):
        if "CHECK_DEFAULT" in m.group(0) and re.search(r"\.\s*protect\s*\(", src.bare):
            continue  # the app runs the check itself (csrf.protect() before a request)
        above = src.window(src.line(m.start()), 15)
        if not re.search(r"(?i)class\s+\w*test|def\s+\w*test|TESTING", above):
            yield src.found("own-py-csrf-off", m.start())


_PHP_EXCEPT = re.compile(r"\$except\s*=\s*\[|validateCsrfTokens\s*\(\s*except\s*:\s*\[")
_PHP_CSRF_FILE = re.compile(
    r"VerifyCsrfToken|ValidateCsrfToken|validateCsrfTokens|PreventRequestForgery"
)
_PHP_SIGNED = re.compile(
    r"(?i)webhook|stripe|paypal|callback|notify|ipn|hook|sanctum|api/|saml|oauth|oidc|sso"
)
_PHP_FORM_OFF = re.compile(r"['\"]csrf_protection['\"]\s*=>\s*false")
_STRING = re.compile(r"['\"]([^'\"\n]*)['\"]")


def _php_csrf(src: Source) -> Iterator[Found]:
    if _PHP_CSRF_FILE.search(src.clean):
        for m in _PHP_EXCEPT.finditer(src.bare):
            end = src.bare.find("]", m.end())
            listed = _STRING.findall(src.clean[m.end() : end if end > 0 else m.end()])
            if any(not _PHP_SIGNED.search(path) for path in listed):
                yield src.found("own-php-csrf", m.start())
    for m in _PHP_FORM_OFF.finditer(src.clean):
        yield src.found("own-php-csrf-off", m.start())


_YAML_CSRF = re.compile(
    r"(?m)^[ \t]*csrf_protection\s*:\s*(?:false\b|\n[ \t]+enabled\s*:\s*false\b)"
)


def symfony_yaml(text: str) -> list[Found]:
    """Symfony's framework config with the CSRF check set to false."""
    out = []
    for m in _YAML_CSRF.finditer(text):
        start = text.rfind("\n", 0, m.start()) + 1
        if not text[start : m.start()].lstrip().startswith("#"):
            out.append(Found("own-php-csrf-off", text.count("\n", 0, m.start()) + 1))
    return out


# --- server and environment files ----------------------------------------------------------------

# A committed .env (not an example of one): a password or secret short enough that a key scanner
# passes it by, and short enough to guess.
_ENV_SET = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?(?P<name>[A-Z][A-Z0-9_]*?(?:SECRET|PASSWORD|PASSWD|PWD|TOKEN"
    r"|SECRET_KEY|API_KEY|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY|SIGNING_KEY))[ \t]*=[ \t]*"
    r"(?P<q>['\"]?)(?P<value>[^'\"\s#]*)(?P=q)"
)
ENV_SHORT = 20  # characters; a longer value is a key scanner's to find
# What says a .env is for a developer's machine or tests: a comment at the top, the file's name,
# the environment it sets, or debug on with a host on this machine.
_ENV_DEV_COMMENT = re.compile(
    r"(?im)^[ \t]*#.*\b(?:example|sample|template|development|defaults?|local|tests?)\b"
)
_ENV_DEV_NAME = re.compile(
    r"(?i)^\.env\.(?:example|sample|template|dist|local|dev|development|test|testing)(?:\.|$)"
)
_ENV_DEV_SET = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?(?:APP_ENV|NODE_ENV|RAILS_ENV|RACK_ENV|FLASK_ENV|ENVIRONMENT"
    r"|ENV)[ \t]*=[ \t]*['\"]?(?:local|development|dev|test|testing)['\"]?(?=\s|#|$)"
)
_ENV_DEBUG_ON = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?(?:APP_)?DEBUG[ \t]*=[ \t]*['\"]?(?:true|1|on|yes)\b"
)
_ENV_LOCAL_HOST = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:HOST|URL)[ \t]*=[ \t]*['\"]?(?:https?://)?"
    r"(?:localhost|127\.0\.0\.1)\b"
)


def env_for_development(text: str, rel: str = "") -> bool:
    """Whether a .env says it is for a developer's machine or tests: its name (.env.local,
    .env.example), a comment at the top, APP_ENV or NODE_ENV set to local, development or test,
    or debug on with a host on this machine."""
    head = "\n".join(text.splitlines()[:15])
    return bool(
        _ENV_DEV_NAME.match(rel.rsplit("/", 1)[-1])
        or _ENV_DEV_COMMENT.search(head)
        or _ENV_DEV_SET.search(text)
        or (_ENV_DEBUG_ON.search(text) and _ENV_LOCAL_HOST.search(text))
    )


def _stand_in(value: str) -> bool:
    """No secret: a reference to another variable ($DB_PASS, ${X}), a note in brackets, a
    placeholder or a value that means none (secret_triage, the key scan's own test), or one
    character repeated (xxx, ***)."""
    return value[0] in "$<{" or is_placeholder(value) or (len(value) >= 3 and len(set(value)) == 1)


def dotenv(text: str, rel: str = "") -> list[Found]:
    """A short password or secret in a committed .env. A placeholder or a value that means none
    (REDIS_PASSWORD=null) is no secret. A file for a developer's machine or tests is reported at
    info (own-env-secret-dev), not hidden; one inside the served files keeps its full rating
    whatever it says, since anyone can download it from the site."""
    dev = env_for_development(text, rel) and not served_file(rel)
    rule = "own-env-secret-dev" if dev else "own-env-secret"
    out = []
    for m in _ENV_SET.finditer(text):
        value = m.group("value")
        if value and len(value) < ENV_SHORT and not _stand_in(value):
            out.append(Found(rule, text.count("\n", 0, m.start()) + 1))
    return out


# nginx's autoindex and Apache's Options Indexes: a folder without an index page is listed.
_LISTING_ON = re.compile(
    r"(?im)^[ \t]*(?:autoindex[ \t]+on\b|Options\b[^\n#]*?(?<![-\w])\+?Indexes\b)"
)


def server_conf(text: str) -> list[Found]:
    return [
        Found("own-conf-listing", text.count("\n", 0, m.start()) + 1)
        for m in _LISTING_ON.finditer(text)
    ]


# --- MD5 or SHA-1 on a password ---------------------------------------------------------------

# password, passwd, passphrase or pwd anywhere in a name, or "pass" as a word of its own.
_PASSWORD = re.compile(
    r"(?i)[\w$]*(?:pass(?:word|wd|phrase)|passwd|pwd|(?<![a-z])pass(?![a-z]))[\w$]*"
)
_NOT_A_PASSWORD = re.compile(r"(?i)token|reset|hint|url|link|length|label|field|^pass$")
_ALREADY_HASHED = re.compile(r"(?i)hash|digest")
_NOT_FOR_SECURITY = re.compile(r"usedforsecurity\s*=\s*False")  # Python says so itself
# Checking a password against a list of leaked ones sends the start of its SHA-1: that list
# is keyed that way, and nothing is stored.
_BREACH_LOOKUP = re.compile(r"(?i)pwned|hibp|breach")
_WEAK_HASH = {
    "python": re.compile(
        r"(?<![\w.])(?:hashlib\s*\.\s*)?(?:md5|sha1)\s*\("
        r"|hashlib\s*\.\s*new\s*\(\s*['\"](?:md5|sha1)['\"]"
    ),
    "js": re.compile(
        r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]|(?<![\w$.])(?:md5|sha1|MD5|SHA1)\s*\("
        r"|CryptoJS\s*\.\s*(?:MD5|SHA1)\s*\("
    ),
    "ruby": re.compile(
        r"Digest::(?:MD5|SHA1)\b|OpenSSL::Digest(?:::(?:MD5|SHA1)\b|\.new\s*\(\s*['\"](?:md5|sha1))"
    ),
    "php": re.compile(
        r"(?<![\w$>:])(?:md5|sha1)\s*\(|(?<![\w$>:])hash\s*\(\s*['\"](?:md5|sha1)['\"]"
    ),
}


_CHAINED = re.compile(r"\s*(?:\.|::|->)\s*[\w$]+\s*")


def _chain_end(src: Source, at: int) -> int:
    """Where a call that ends near an offset stops, with the calls chained onto it:
    createHash('md5') .update(x) .digest('hex')."""
    bare = src.bare
    open_at = bare.rfind("(", max(0, at - 40), at + 1)
    for _ in range(8):
        if open_at >= 0 and bare[open_at : open_at + 1] == "(":
            at = max(at, close_of(bare, open_at) + 1)
        more = _CHAINED.match(bare, at)
        if more is None:
            break
        at = more.end()
        open_at = at if bare[at : at + 1] == "(" else -1
    return at


def _pwhash(src: Source) -> Iterator[Found]:
    rule = {"python": "py", "js": "js", "ruby": "rb", "php": "php"}[src.lang]
    for m in _WEAK_HASH[src.lang].finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        # The line up to the call, and the call with what is chained onto it.
        a = src.lines.span(src.line(m.start()), src.line(m.start()))[0]
        text = src.clean[a : _chain_end(src, m.end())]
        if re.search(r"(?i)hmac", text) or _NOT_FOR_SECURITY.search(text):
            continue
        if _BREACH_LOOKUP.search(src.window(src.line(m.start()), 6, 6, clean=True)):
            continue
        # What the result is stored as counts by its name; what goes into the call does not
        # when it is a hash already (md5(email + password_hash) for a session id).
        given = [n.group(0) for n in _PASSWORD.finditer(text, m.start() - a)]
        names = [n.group(0) for n in _PASSWORD.finditer(text, 0, m.start() - a)]
        names += [n for n in given if not _ALREADY_HASHED.search(n)]
        if any(not _NOT_A_PASSWORD.search(n) for n in names):
            yield src.found(f"own-{rule}-pwhash", m.start())


MODULE = Module(
    checks={
        "python": (_switches("own-py-xxe", _PY_XXE), _py_csrf, _pwhash),
        "js": (
            _switches("own-js-xxe", _JS_XXE, re.compile(r"(?i)libxml")),
            _pwhash,
        ),
        "ruby": (
            _switches("own-rb-xxe", _RB_XXE, re.compile(r"Nokogiri|LibXML|XML::")),
            _rb_csrf,
            _pwhash,
        ),
        "php": (_switches("own-php-xxe", _PHP_XXE), _php_csrf, _pwhash),
    },
    words={
        "python": r"resolve_entities|feature_external|disable_entities|csrf|CSRF|MIDDLEWARE"
        r"|md5|sha1",
        "js": r"noent|NOENT|md5|sha1|MD5|SHA1",
        "ruby": r"noent|NOENT|substitute_entities|forgery|authenticity_token|MD5|SHA1|md5"
        r"|sha1|ApplicationController|Rails::Application",
        "php": r"libxml|LIBXML|substituteEntities|except|csrf|md5|sha1",
    },
    after=_rb_settle,
)
