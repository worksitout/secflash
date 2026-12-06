"""Small text helpers the SQL rules share: a statement with its string literals and dollar-quoted
bodies blanked (same length, so positions still match the original), names with their schema, role
lists, and the pieces of a GRANT or REVOKE. Nothing here decides anything about a finding.
Uses: re. Used by: worker.jobs.code_rules.{sqlfunctions,sqldynamic,sqlaccess}.
"""

import re
from dataclasses import dataclass

_DOLLAR = re.compile(r"\$([A-Za-z_]\w*)?\$")
NAME = r'(?:"[^"]+"|[\w$]+)'
QNAME = rf"{NAME}(?:\s*\.\s*{NAME})?"
# A session-level search_path: after it a name with no schema may live anywhere.
_SET_PATH = re.compile(r"(?is)^set\s+(?:session\s+|local\s+)?search_path\b")
_SET_CONFIG = re.compile(r"(?i)\bset_config\s*\(")
_PATH_PUBLIC_FIRST = re.compile(
    r'(?is)^set\s+(?:session\s+|local\s+)?search_path\s*(?:=|to)\s*"?public\b'
)
_GRANT = re.compile(
    r"(?is)^(?P<verb>grant|revoke)\s+(?:grant\s+option\s+for\s+)?(?P<privs>.+?)\s+on\s+(?P<on>.+?)"
    r"\s+(?:to|from)\s+(?P<roles>.+)$"
)
_DEFAULTS = re.compile(
    r"(?is)^alter\s+default\s+privileges\s+(?P<scope>.*?)\b(?P<verb>grant|revoke)\s+"
    r"(?:grant\s+option\s+for\s+)?(?P<privs>.+?)\s+on\s+(?P<kind>tables|functions|routines)\s+"
    r"(?:to|from)\s+(?P<roles>.+)$"
)
_ROLE_TAIL = re.compile(r"(?is)\s+(?:with\s+grant\s+option|granted\s+by\s+.+|cascade|restrict)\s*$")


def mask(text: str) -> tuple[str, list[tuple[int, int]]]:
    """(the text with what is inside '...' and $$...$$ turned into spaces, the spans of the dollar
    bodies). Line breaks and length are kept, so an index in one is the same place in the other."""
    out = list(text)
    spans: list[tuple[int, int]] = []
    i, n = 0, len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if c == "'":
            end = i + 1
            while end < n and not (text[end] == "'" and text[end : end + 2] != "''"):
                end += 2 if text[end] == "'" else 1
            blank(i + 1, min(end, n))
            i = end + 1
        elif c == '"':
            end = text.find('"', i + 1)
            i = n if end < 0 else end + 1
        elif c == "$" and (m := _DOLLAR.match(text, i)):
            close = text.find(m.group(0), m.end())
            end = n if close < 0 else close
            blank(m.end(), end)
            spans.append((m.end(), end))
            i = n if close < 0 else close + len(m.group(0))
        else:
            i += 1
    return "".join(out), spans


def no_comments(text: str) -> str:
    """The text with -- and /* */ comments turned into spaces; strings and line breaks stay."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "'":
            end = i + 1
            while end < n and not (text[end] == "'" and text[end : end + 2] != "''"):
                end += 2 if text[end] == "'" else 1
            i = end + 1
            continue
        if text.startswith("--", i) or text.startswith("/*", i):
            end = text.find("\n", i) if c == "-" else text.find("*/", i + 2)
            end = n if end < 0 else end + (0 if c == "-" else 2)
            for k in range(i, end):
                if out[k] != "\n":
                    out[k] = " "
            i = end
            continue
        i += 1
    return "".join(out)


def group_end(text: str, open_at: int) -> int:
    """The index after the bracket that closes the one opening at open_at."""
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


def top_split(text: str, sep: str) -> list[tuple[int, int]]:
    """The spans of `text` between each `sep` that sits outside every bracket."""
    spans: list[tuple[int, int]] = []
    depth, start, i = 0, 0, 0
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
        elif depth == 0 and text.startswith(sep, i):
            spans.append((start, i))
            i += len(sep)
            start = i
            continue
        i += 1
    spans.append((start, len(text)))
    return spans


def split_name(raw: str) -> tuple[str | None, str]:
    """(schema, name) of a possibly quoted, possibly schema-qualified name, lower-cased."""
    parts = re.findall(r'"([^"]+)"|([^.\s"]+)', raw.strip())
    names = [(a or b).lower() for a, b in parts]
    return (names[-2] if len(names) > 1 else None), (names[-1] if names else "")


class Schemas:
    """Which schema a name with none written lands in: public, until the file sets its own
    search_path. From then on it is unknown ("") for the rest of that file."""

    def __init__(self) -> None:
        self.loose = False

    def note(self, stmt: str, masked: str) -> None:
        if _SET_PATH.match(masked):
            self.loose = not _PATH_PUBLIC_FIRST.match(masked)
        elif _SET_CONFIG.search(masked) and "search_path" in stmt.lower():
            self.loose = True

    def of(self, raw: str) -> tuple[str, str]:
        schema, name = split_name(raw)
        return (schema if schema is not None else ("" if self.loose else "public")), name


def roles(raw: str) -> set[str]:
    raw = _ROLE_TAIL.sub("", raw.strip())
    out = set()
    for part in raw.split(","):
        words = part.strip().split()
        if words:
            out.add(words[-1].strip('"').lower())  # "group x" and "role x" name x
    return out


@dataclass
class Grant:
    grant: bool  # False for a revoke
    privs: set[str]  # first word of each privilege; one limited to columns is left out
    kind: str  # table, function, schema, or "" for anything else
    every_in: list[str]  # schemas of "all tables/functions in schema ..."
    names: list[str]  # the objects named, as written
    roles: set[str]
    defaults: bool = False  # ALTER DEFAULT PRIVILEGES: applies to what is created later


_OTHER_KIND = re.compile(
    r"(?is)^(sequence|database|domain|foreign|language|large|parameter|tablespace|type"
    r"|all\s+sequences)\b"
)
_ALL_IN = re.compile(r"(?is)^all\s+(tables|functions|routines|procedures)\s+in\s+schema\s+(.+)$")


def _privs(raw: str) -> set[str]:
    out = set()
    for a, b in top_split(raw, ","):
        item = raw[a:b].strip().lower()
        if item and "(" not in item:
            out.add(item.split()[0])
    return out


def grant(masked: str) -> Grant | None:
    """A GRANT, REVOKE or ALTER DEFAULT PRIVILEGES statement taken apart, else None."""
    if m := _DEFAULTS.match(masked):
        scope = re.search(r"(?is)\bin\s+schema\s+(.+?)\s*$", m.group("scope"))
        schemas = [split_name(s)[1] for s in scope.group(1).split(",")] if scope else ["*"]
        kind = "table" if m.group("kind").lower() == "tables" else "function"
        return Grant(
            m.group("verb").lower() == "grant",
            _privs(m.group("privs")),
            kind,
            schemas,
            [],
            roles(m.group("roles")),
            True,
        )
    m = _GRANT.match(masked)
    if not m:
        return None
    on = m.group("on").strip()
    out = Grant(m.group("verb").lower() == "grant", _privs(m.group("privs")), "", [], [], set())
    out.roles = roles(m.group("roles"))
    if _OTHER_KIND.match(on):
        return out
    if every := _ALL_IN.match(on):
        out.kind = "table" if every.group(1).lower() == "tables" else "function"
        out.every_in = [split_name(s)[1] for s in every.group(2).split(",")]
        return out
    word = re.match(r"(?is)(table|function|procedure|routine|schema)\s+", on)
    kind = word.group(1).lower() if word else "table"
    out.kind = "function" if kind in ("procedure", "routine") else kind
    rest = on[word.end() :] if word else on
    out.names = [rest[a:b].split("(")[0].strip() for a, b in top_split(rest, ",")]
    out.names = [n for n in out.names if n]
    return out
