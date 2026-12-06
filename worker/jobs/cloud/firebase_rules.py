"""Reads Firestore and Storage security rules as text and says one thing only: whether a rule on
the whole database or bucket (a match for every path, like /{document=**}) lets anyone read or
write with no condition at all. Open means `if true`, no condition, or the test-mode rule
`if request.time < timestamp.date(...)` before its date; that rule after its date is reported as
run out. Any other condition is taken as a real one and never judged, and a rule on one collection
or folder is never flagged, so a public collection is no alarm. Nothing is sent anywhere. Pure.

Uses: the standard library. Used by: worker.jobs.cloud.firebase.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date

READ = {"read", "get", "list"}
WRITE = {"write", "create", "update", "delete"}
# What comes before the match for every path: the database's or the bucket's own prefix.
ROOTS = {
    "cloud.firestore": ("databases", "*", "documents"),
    "firebase.storage": ("b", "*", "o"),
}
EVERYTHING = "{**}"
ALLOW = re.compile(r"allow\s+(?P<ops>[a-z,\s]+?)\s*(?::\s*if\b(?P<cond>.*))?", re.S)
TEST_MODE = re.compile(
    r"request\.time<=?timestamp\.date\((\d{4}),(\d{1,2}),(\d{1,2})\)"  # spaces are removed first
)


@dataclass(frozen=True)
class Verdict:
    read: bool = False  # anyone can read everything
    write: bool = False  # anyone can write everything
    until: date | None = None  # when only test-mode rules open it: the day they stop allowing
    ran_out: date | None = None  # a test-mode rule on everything that no longer allows

    @property
    def open(self) -> bool:
        return self.read or self.write


def _plain(source: str) -> str:
    """The rules without comments, and with every string emptied, so braces and words inside
    them can't be taken for rules."""
    out: list[str] = []
    i, n = 0, len(source)
    while i < n:
        two = source[i : i + 2]
        if two == "//":
            end = source.find("\n", i)
            i = n if end < 0 else end
        elif two == "/*":
            end = source.find("*/", i + 2)
            i = n if end < 0 else end + 2
        elif source[i] in "'\"":
            quote, i = source[i], i + 1
            while i < n and source[i] != quote:
                i += 2 if source[i] == "\\" else 1
            i += 1
            out.append('""')
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


def _segments(path: str) -> list[str]:
    """A match path's parts, with each wildcard reduced to what it covers: * for one part,
    {**} for everything below."""
    out: list[str] = []
    for part in path.split("/"):
        part = part.strip()
        if part.startswith("{"):
            part = EVERYTHING if part.rstrip("}").endswith("=**") else "*"
        if part:
            out.append(part)
    return out


def _statements(text: str) -> Iterator[tuple[str, list[str], str]]:
    """Every statement inside a match block, as (service, the full path it sits under, its
    text). Function bodies and anything outside a service are skipped."""
    stack: list[tuple[str, list[str] | None]] = []  # per open block: (service, path) or no path
    buf = ""
    i, n = 0, len(text)

    def here() -> tuple[str, list[str]] | None:
        if not stack or any(path is None for _, path in stack):
            return None
        return stack[-1][0], [part for _, path in stack for part in path or []]

    while i < n:
        ch = text[i]
        header = buf.strip()
        if ch == "{" and header.startswith("match") and buf.rstrip().endswith("/"):
            end = text.find("}", i)  # a wildcard in the path, not the block
            end = n - 1 if end < 0 else end
            buf += text[i : end + 1]
            i = end + 1
            continue
        if ch == "{":
            service = stack[-1][0] if stack else ""
            if header.startswith("service"):
                stack.append((header.removeprefix("service").strip(), []))
            elif header.startswith("match") and service:
                stack.append((service, _segments(header.removeprefix("match"))))
            else:
                stack.append((service, None))
            buf = ""
        elif ch in ";}":
            where = here()
            if where and header:
                yield where[0], where[1], header
            if ch == "}" and stack:
                stack.pop()
            buf = ""
        else:
            buf += ch
        i += 1


def _unwrapped(cond: str) -> str:
    """The condition without spaces or the brackets around the whole of it."""
    cond = re.sub(r"\s+", "", cond)
    while cond.startswith("(") and cond.endswith(")"):
        depth = 0
        for at, ch in enumerate(cond):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and at < len(cond) - 1:
                return cond  # the first bracket closes early: (a) && (b)
        cond = cond[1:-1]
    return cond


def _test_date(cond: str) -> date | None:
    found = TEST_MODE.fullmatch(cond)
    if not found:
        return None
    try:
        return date(*(int(part) for part in found.groups()))
    except ValueError:
        return None


def verdict(source: str, service: str, today: date) -> Verdict:
    """What the rules of one Firestore database or Storage bucket let anyone do. `service` is
    cloud.firestore or firebase.storage."""
    root = ROOTS.get(service)
    if root is None:
        return Verdict()
    read = write = for_good = False
    until: date | None = None
    ran_out: date | None = None
    for declared, path, statement in _statements(_plain(source)):
        if declared != service or len(path) != len(root) + 1 or path[-1] != EVERYTHING:
            continue
        if path[0] != root[0] or path[2] != root[2]:
            continue
        for part in re.split(r"(?=\ballow\b)", statement):
            allow = ALLOW.fullmatch(part.strip())
            if not allow:
                continue
            ops = {op.strip() for op in allow["ops"].split(",")}
            cond = _unwrapped(allow["cond"]) if allow["cond"] is not None else "true"
            ends = _test_date(cond)
            if ends is not None and ends <= today:
                ran_out = max(ran_out or ends, ends)
                continue
            if cond != "true" and ends is None:
                continue
            read, write = read or bool(ops & READ), write or bool(ops & WRITE)
            if ends is None:
                for_good = True
            else:
                until = max(until or ends, ends)
    return Verdict(read, write, None if for_good else until, ran_out)
