"""Is a gitleaks match really a secret? Judged from the key as read in memory (never stored): a
key that is public by design (Stripe publishable, Google browser, PostHog project), an obvious
placeholder (YOUR_KEY, xxxx, all zeros, a sequence, a Slack sample, a whole value such as null or
secret; the code scan's .env rule asks the same, code_patterns.own_settings), a browser extension's
manifest.json "key", or, for the generic rule only, what its loose pattern also catches: a
function or cache-key name (a password rule's quoted passphrase is no name), a migration's
name in a migrations folder, a value the line itself labels a fingerprint, hash, checksum or
identifier (a client id, a publishable key), the next line's name picked up after an empty
value, text in a translation file, an example in API documentation, a commented-out line of an
example or template file, a lock file's checksum and one line of a file that is a list of
checksums. A rule for one provider's key format is never dropped for where the key is; a rule
that matches a shape any token has (a curl header, a JWT) is rated lower in a documentation file
(docs_level). value_note names two kinds of value that stay reported but are most likely not
real: a provider's key that is an API documentation example and a generic match in the env of a
CI file (worker.jobs.secret_context reads where a value sits).
Uses: re, core.confidence_facts (what counts as documentation), core.findings,
worker.jobs.secret_context, worker.jobs.security.gitleaks.public_label.
Used by: worker.jobs.secret_head, worker.jobs.code_secrets, worker.jobs.code_upload and
worker.jobs.code_patterns.own_settings (is_placeholder).
"""

import re

from core.confidence_facts import in_docs as docs_place
from core.findings import Severity
from worker.jobs import secret_context
from worker.jobs.security.gitleaks import public_label, rule_secrets

# "your" counts wherever a word starts (Bearer your_token, api_your_key_here); the short "my" and
# "the" only at the start, where they can't be part of a random key.
_WORDS = re.compile(
    r"(?i)^(my|the)[_\-. ]|(?:^|[^a-z0-9])your[_\-. ]|^<.*>$|^\$\{.*\}$|^\{\{.*\}\}$|x{4,}|T0{6,}"
    r"|B0{6,}|example|placeholder|change[_-]?me|replace[_-]?me|dummy|sample|redacted"
    r"|not[_-]?a[_-]?real|random|1234567890|abc123"
)
# A whole value that means "nothing set here" or names what belongs there (REDIS_PASSWORD=null,
# DB_PASSWORD=secret in a framework's sample .env). Whole values only: a key may contain the word.
_NO_VALUE = re.compile(
    r"(?i)(?:null|none|nil|undefined|false|true|empty|secret|password|passwd|changeme|changeit"
    r"|todo|tbd|n/?a|x{3,}|\*{3,})"
)
_SEQUENCES = ("01234567890123456789", "abcdefghijklmnopqrstuvwxyz")
GENERIC = "generic"
GENERIC_RULE = "generic-api-key"
_MIGRATIONS = re.compile(r"(?:^|/)(?:migrations|migrate|alembic/versions)/")
_MIGRATION_NAME = re.compile(r"\d{3,}_[a-z0-9_]+")
# What the line calls the value, right before it: not a credential but something public or
# derived. "key hash" is the hash of a key, "unique_key" and "key_id" name a record.
# The same for a name that says identifier: a client, app, project, tenant or account id, a
# publishable or site key. CLIENT_SECRET, SECRET_KEY, API_KEY and PRIVATE_KEY end differently.
_LABEL = re.compile(
    r"(?i)(?:fingerprint|key[-_ ]?hash|checksum|digest|integrity|sha-?(?:1|224|256|384|512)(?:sum)?"
    r"|md5(?:sum)?|(?:gpg|pgp)[-_ ]?(?:public[-_ ]?)?key(?:[-_ ]?id)?|public[-_ ]?key"
    r"|unique[-_]?key|key[-_ ]?id|publishable(?:[-_ ]?key)?|site[-_ ]?key"
    r"|(?:client|app|application|project|tenant|account|org|organi[sz]ation|workspace|team"
    r"|measurement|tracking)[-_ ]?id)$"
)
_BEFORE_VALUE = " \t:=`'\"([{<"
_EXAMPLE_FILE = re.compile(r"(?i)(?:^|[._-])(?:template|example|sample|dist)(?:$|[._-])")
_COMMENT = re.compile(r"^\s*(?:#|//|;|--)")
DOCS_NOTE = " It is in a documentation file, where such values are usually examples."
# Rules that match the shape of any token, not one provider's key format, and what a match is
# rated at most when every file it is in is documentation. A JWT can be a long-lived service key,
# so it only goes one step down; a provider's key format keeps its rating wherever it is.
_DOCS_LEVEL = {
    "generic": Severity.info,
    "curl-auth": Severity.info,
    "jwt": Severity.medium,
}
# Lock files: package managers and translation tools write a checksum per entry into them.
_LOCK_FILE = re.compile(
    r"(?i)(?:\.lock|^package-lock\.json|^npm-shrinkwrap\.json|^pnpm-lock\.yaml|^go\.sum)$"
)
LOCK_FILE = "a lock file's checksum"
# Files of interface text, one entry per string: a folder named for translations and a data format.
_LOCALE_DIR = re.compile(r"(?i)(?:^|/)(?:locales?|i18n|l10n|lang|langs|languages|translations?)/")
_LOCALE_EXT = re.compile(r"(?i)\.(?:json|ya?ml|po|pot|properties|arb|xlf|xliff|resx|strings|ftl)$")
LOCALE_FILE = "text in a translation file"
NEXT_NAME = "the next line's name, after an empty value"
API_EXAMPLE = "an example in API documentation"
# A curl header's token that is only words in one case (managed_user_access_token): a stand-in.
_CURL = "curl-auth"
_WORDS_ONLY = re.compile(r"[a-z]+(?:[_-][a-z]+)+|[A-Z]+(?:[_-][A-Z]+)+")
# value_note's answers, stored on a finding as evidence["value_note"].
NOTE_API_EXAMPLE = "api_example"
NOTE_CI_TEST = "ci_test"
# The length of an MD5, SHA-1 and SHA-256 in hex. One such value can be a key; a file with many
# different ones of the same length is a list of checksums.
_HASH_LENGTHS = (32, 40, 64)
_HEX = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,64}(?![0-9a-fA-F])")
CHECKSUM_LIST = 10  # different values of one length in the file before it counts as a list


def docs_level(rule: str) -> Severity | None:
    """The highest rating of a match of this rule found only in documentation files, or None
    when the rule is judged the same everywhere (a provider's key format)."""
    return next((lvl for start, lvl in _DOCS_LEVEL.items() if rule.startswith(start)), None)


def by_file(rule: str, file: str) -> str | None:
    """Why a match is no secret, told from the rule and the file's name alone (no file is
    read, so it also works past the cap on how many matches are read back)."""
    if not rule.startswith(GENERIC):
        return None
    if _LOCK_FILE.search(file.rsplit("/", 1)[-1]):
        return LOCK_FILE
    if _LOCALE_DIR.search(file) and _LOCALE_EXT.search(file):
        return LOCALE_FILE
    return None


def _checksum_list(keys: list[str], text: str) -> bool:
    """Whether every key is a hex value the length of a hash, in a file that holds
    CHECKSUM_LIST or more different values of that length."""
    lengths = {len(k) for k in keys}
    if not text or len(lengths) != 1 or not lengths <= set(_HASH_LENGTHS):
        return False
    if not all(_HEX.fullmatch(k) for k in keys):
        return False
    (size,) = lengths
    return len({m.lower() for m in _HEX.findall(text) if len(m) == size}) >= CHECKSUM_LIST


def is_placeholder(key: str) -> bool:
    """A stand-in, not a key: YOUR_KEY, <token>, ${VAR}, xxxx, change-me, all one character, a
    sequence, or a whole value that means nothing is set (null, none, false, secret)."""
    if _WORDS.search(key) or _NO_VALUE.fullmatch(key.strip()):
        return True
    plain = re.sub(r"[^a-z0-9]", "", key.lower())
    if len(plain) >= 8 and len(set(plain)) <= 2:  # 0000..., aaaa..., xyxy...
        return True
    return len(plain) >= 8 and any(plain in s for s in _SEQUENCES)


def is_name(key: str, window: str, rule: str = "") -> bool:
    """A word, not a key: no digit anywhere, or it is called like a function. Not a password
    rule's quoted value that reads like a passphrase (passphrase)."""
    if re.search(re.escape(key) + r"\s*\(", window):
        return True
    return not re.search(r"\d", key) and not passphrase(rule, key, window)


# A character no code name has: a space or punctuation other than - _ . / : (paths, autocomplete
# values such as current-password, dotted names).
_PHRASE_MARK = re.compile(r"[\s!@#$%^&*+=?~,;]")
# Words in one run, each starting with a capital, the first too (IamUsedForTesting): not the
# lower camel case or snake case of a variable or field name.
_CAPITAL_WORDS = re.compile(r"(?:[A-Z][a-z]+){2,}[A-Z]?[a-z]*")


def passphrase(rule: str, key: str, window: str) -> bool:
    """A password rule's value quoted as text, of 8 or more characters, that is a phrase (a space
    or a mark no name has) or words that each start with a capital: a password without a digit
    (a testing account's password in a login form), not a name."""
    if "password" not in rule or len(key) < 8:
        return False
    if not re.search(r"(['\"`])" + re.escape(key) + r"\1", window):
        return False
    return bool(_PHRASE_MARK.search(key) or _CAPITAL_WORDS.fullmatch(key))


def _labelled(key: str, window: str) -> bool:
    """Whether the text right before the key on its line names it a fingerprint, hash or id."""
    for line in window.splitlines():
        at = line.find(key)
        if at >= 0:
            return bool(_LABEL.search(line[:at].rstrip(_BEFORE_VALUE)))
    return False


def _next_name(key: str, window: str) -> bool:
    """Whether the key is the name a line starts with (NAME= or "name":). The generic pattern
    runs over a line break, so after an empty value it takes the next line's name for the key.
    Not when that line's own value matches the pattern: the match over the break hides it, so
    the finding stays for a person to look at."""
    name = key.rstrip("=")
    for line in window.splitlines():
        start = line.lstrip(" \t\"'`")
        if name and start.startswith(name):
            rest = start[len(name) :].lstrip(" \t\"'`")
            if rest[:1] in ("=", ":"):
                return not rule_secrets(line, GENERIC_RULE)
    return False


def _generic(
    file: str, keys: list[str], window: str, text: str = "", line: int = 0, rule: str = ""
) -> str | None:
    """Why a match of the generic rule is no secret, from where it is and what the line says.
    text is the whole file and line the match's first line, when the caller has them."""
    if all(is_name(k, window, rule) for k in keys):
        return "a name, not a key"
    if all(_next_name(k, window) for k in keys):
        return NEXT_NAME
    if all(secret_context.api_example(file, text, line, k) for k in keys):
        return API_EXAMPLE
    if _checksum_list(keys, text):
        return "one of a list of checksums"
    if _MIGRATIONS.search(file) and all(_MIGRATION_NAME.fullmatch(k) for k in keys):
        return "a migration's name"
    if all(_labelled(k, window) for k in keys):
        return "a fingerprint, hash or id"
    lines = [line for line in window.splitlines() if line.strip()]
    if _EXAMPLE_FILE.search(file.rsplit("/", 1)[-1]) and all(_COMMENT.match(x) for x in lines):
        return "a commented-out example"
    return None


def in_docs(file: str) -> bool:
    """Documentation (a docs file or a file in a docs folder, core.confidence_facts.in_docs):
    a shape rule's match there is rated lower, and says why."""
    return docs_place(file)


def not_a_secret(
    rule: str, file: str, keys: list[str], window: str, text: str = "", line: int = 0
) -> str | None:
    """A short reason when every key found is harmless, else None. text is the whole file the
    match is in and line the match's first line, when the caller has them (they show a list of
    checksums and what the value sits inside)."""
    if not keys:
        return None
    if by_file(rule, file):
        return by_file(rule, file)
    if all(public_label(k) for k in keys):
        return "public by design"
    if all(is_placeholder(k) for k in keys):
        return "placeholder"
    if rule.startswith(_CURL) and all(_WORDS_ONLY.fullmatch(k) for k in keys):
        return "placeholder"
    if file.rsplit("/", 1)[-1] == "manifest.json" and re.search(r'"key"\s*:', window):
        return "browser extension key"
    if rule.startswith(GENERIC):
        return _generic(file, keys, window, text, line, rule)
    return None


def value_note(rule: str, file: str, keys: list[str], text: str, line: int) -> str | None:
    """What a reported match most likely is, when where it sits says so: a provider's key that
    is an example in API documentation, or a generic match in the env of a CI file (a value
    written there for a test run). None for anything else. It lowers confidence, not severity."""
    if not keys or not text or line < 1:
        return None
    if rule.startswith(GENERIC):
        in_env = all(secret_context.ci_env(file, text, line, k) for k in keys)
        return NOTE_CI_TEST if in_env else None
    if all(secret_context.api_example(file, text, line, k) for k in keys):
        return NOTE_API_EXAMPLE
    return None
