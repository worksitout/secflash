"""Whether a string a tool took for a password plainly is none, going by the string and the name
it sits under: empty, a sentence, a status word, a placeholder, a file name, a path, an address
or a module path, or a label that repeats its own name (PASSWORD_RESET = "password_reset"). Short
real passwords (admin, changeme, password under a password name) are not in any of these on purpose.
Uses: re, itertools. Used by: worker.jobs.code_patterns.refine.
"""

import re
from itertools import pairwise

# Not secrets: what a status or a result is called. Real weak passwords (admin, changeme) are not
# in this list on purpose.
STATUS_WORDS = {
    "success", "ok", "okay", "done", "pending", "failed", "failure", "error", "errors", "invalid",
    "valid", "expired", "active", "inactive", "enabled", "disabled", "required", "optional",
    "missing", "unknown", "none", "null", "nil", "undefined", "n/a", "true", "false", "yes", "no",
    "changed", "unchanged", "sent", "unsent", "reset", "set", "unset", "new", "old", "on", "off",
    "updated", "created", "deleted", "saved", "removed", "added",
}  # fmt: skip
# A name that holds a label, a field name or a state, not the secret itself.
LABEL_NAME = re.compile(
    r"(field|name|header|param|label|type|status|state|url|path|prompt|placeholder|message|msg"
    r"|error|help|text|title|hint)s?$",
    re.I,
)
# Something to be filled in later: %s, %(name)s, {}, {name}, {{ name }}, <name>, ${NAME}.
PLACEHOLDER = re.compile(
    r"%\(\w+\)[sd]|%[sd](?![A-Za-z])|\{\{?\s*[\w.]*\s*\}?\}|^<[\w -]+>$|^\$\{\w+\}$|^\$[A-Z_]+$"
)
FILE_NAME = re.compile(
    r"^[\w./\\-]+\.(html?|txt|json|ya?ml|xml|pem|key|crt|cer|pub|py|js|ts|tpl|j2|jinja2?|mjml|md"
    r"|ini|cfg|conf|toml|env|csv|sql|sh|php|rb)$",
    re.I,
)
PATH = re.compile(r"^(~|\.\.?)?(/[a-z0-9_.-]+)+/?$")  # /etc/app/token, ./keys/secret
ADDRESS = re.compile(r"^[a-z][a-z0-9+.-]*://(?![^/]*@)\S*$", re.I)  # no user:password@ in it
# app.auth.tokens.Maker: lower-case packages, then one name. A signed token (three dotted runs of
# mixed-case letters and digits) is not this.
MODULE = re.compile(r"^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+\.[A-Za-z_]\w*$")
LABEL = re.compile(r"^[A-Za-z]+([_.-][A-Za-z]+)*$")
CAMEL = re.compile(r"(?<=[a-z])(?=[A-Z])")


def _words(text: str) -> list[str]:
    """password_reset, PASSWORD-RESET and passwordReset all give [password, reset]."""
    text = text if text.isupper() else CAMEL.sub("_", text)
    return [w.lower() for w in re.split(r"[_.\-]+", text) if w]


def _repeats_name(name: str, value: str, enum_member: bool) -> bool:
    """A label that says what its name says: two words in a row of the value are in the name too
    (INVALID_PASSWORD = "invalid_password", JWT_INVALID_TOKEN = "invalid_token"). One word is not
    enough, or password = "password" would pass; only a member of an Enum may equal its name."""
    one_case = value.islower() or value.isupper()  # snake_case, kebab-case, dotted.words
    if not LABEL.match(value) or not (one_case or value.isalpha()):  # or camelCase
        return False
    said, named = _words(value), _words(name)
    if len(said) == 1:
        return enum_member and said == named
    return not set(pairwise(said)).isdisjoint(pairwise(named))


def plain_word(name: str, value: str, enum_member: bool = False) -> bool:
    """True when `value`, found under `name`, cannot be a password or a key."""
    return (
        not any(c.isalnum() for c in value)
        or any(c.isspace() for c in value.strip())
        or value.lower().rstrip(".!") in STATUS_WORDS  # "Updated." is a message
        or bool(LABEL_NAME.search(name))
        or bool(PLACEHOLDER.search(value))
        or bool(FILE_NAME.match(value) or PATH.match(value) or MODULE.match(value))
        or bool(ADDRESS.match(value))
        or _repeats_name(name, value, enum_member)
    )
