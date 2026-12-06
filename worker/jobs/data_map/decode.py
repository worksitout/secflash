"""Reads a known tool's own request format: which tool a request or a script belongs to, and which
of its fields carry which kind of data. The entries are in tools.py; this file is the shape of an
entry and the reader (query strings, JSON, form bodies, a Base64 or gzip-packed `data` field).
Only kinds of data come out, never a value.
Uses: the standard library, worker.jobs.data_map.kinds. Used by: worker.jobs.data_map (tools,
analyse, build), tests.
"""

import base64
import binascii
import gzip
import io
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from worker.jobs.data_map.kinds import EMAIL, NAME, PHONE

MAX_UNPACKED = 500_000
HASH_RE = re.compile(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", re.I)
# Names tools use for a person's details inside a "traits" or "$set" object.
PERSON_KEYS = {
    "email": EMAIL,
    "$email": EMAIL,
    "name": NAME,
    "$name": NAME,
    "first_name": NAME,
    "last_name": NAME,
    "firstName": NAME,
    "lastName": NAME,
    "$first_name": NAME,
    "$last_name": NAME,
    "phone": PHONE,
    "$phone": PHONE,
}


@dataclass(frozen=True)
class Tool:
    """One tool. `scripts` and `requests` are "host/path" starts ("*." matches any subdomain).
    `query` maps a query or form field to a kind of data; `json` does the same for a dotted path
    into a JSON body (lists are walked through); `people` are JSON paths to an object of a
    person's details (PERSON_KEYS). `docs` is the vendor page the format was read from."""

    id: str
    name: str
    category: str  # third-party-web's word: analytics, ad, tag-manager, customer-success
    docs: str
    scripts: tuple[str, ...] = ()
    requests: tuple[str, ...] = ()
    query: dict[str, str] = field(default_factory=dict)
    json: dict[str, str] = field(default_factory=dict)
    people: tuple[str, ...] = ()
    # The query field holding Google's consent state ("G1" + ads + analytics, 1 is granted).
    google_consent: str = ""


@dataclass(frozen=True)
class Decoded:
    kind: str
    form: str  # "plain" or "hashed"
    field: str  # the tool's own field name, shown as evidence
    value: str  # in memory only: lets the caller look for an ID inside a page address


def _matches(pattern: str, host: str, path: str) -> bool:
    want_host, _, want_path = pattern.partition("/")
    if want_host.startswith("*."):
        if host != want_host[2:] and not host.endswith(want_host[1:]):
            return False
    elif host != want_host:
        return False
    return path.startswith("/" + want_path)


def _find(tools: tuple[Tool, ...], url: str, attr: str) -> Tool | None:
    parts = urlsplit(url)
    host, path = (parts.hostname or "").lower(), parts.path
    for tool in tools:
        if any(_matches(p, host, path) for p in getattr(tool, attr)):
            return tool
    return None


def tool_for_request(tools: tuple[Tool, ...], url: str) -> Tool | None:
    return _find(tools, url, "requests")


def tool_for_script(tools: tuple[Tool, ...], url: str) -> Tool | None:
    return _find(tools, url, "scripts")


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return None


def _unpack(text: str) -> Any:
    """A `data` field: JSON as it is, or Base64 of it."""
    doc = _json(text)
    if doc is not None:
        return doc
    try:
        return _json(base64.b64decode(text + "=" * (-len(text) % 4)).decode("utf-8", "ignore"))
    except (binascii.Error, ValueError):
        return None


def read(url: str, body: bytes) -> tuple[dict[str, str], list[Any]]:
    """Every query or form field of a request, and every JSON document in it."""
    fields = dict(parse_qsl(urlsplit(url).query, keep_blank_values=False))
    docs: list[Any] = []
    if body[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as packed:
                body = packed.read(MAX_UNPACKED)
        except (OSError, EOFError):
            body = b""
    text = body.decode("utf-8", "ignore").strip()
    if not text:
        return fields, docs
    doc = _json(text) if text[0] in "[{" else None
    if doc is not None:
        docs.append(doc)
        return fields, docs
    # A form body, or one query string per line (several hits in one POST).
    for line in text.splitlines():
        for key, value in parse_qsl(line, keep_blank_values=False):
            fields.setdefault(key, value)
    if "data" in fields:
        packed_doc = _unpack(fields["data"])
        if packed_doc is not None:
            docs.append(packed_doc)
    return fields, docs


def _walk(doc: Any, path: list[str]) -> list[Any]:
    """Every value at a dotted path; a list anywhere on the way is walked through."""
    if isinstance(doc, list):
        return [found for item in doc for found in _walk(item, path)]
    if not path:
        return [doc]
    if isinstance(doc, dict) and path[0] in doc:
        return _walk(doc[path[0]], path[1:])
    return []


def _form(value: str) -> str:
    return "hashed" if HASH_RE.fullmatch(value.strip()) else "plain"


def decode(tool: Tool, url: str, body: bytes) -> list[Decoded]:
    """The kinds of data this tool's request carries, by its own field names."""
    fields, docs = read(url, body)
    out: list[Decoded] = []

    def add(kind: str, name: str, value: Any) -> None:
        if isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value):
            out.append(Decoded(kind, _form(str(value)), name, str(value)))

    for name, kind in tool.query.items():
        if name in fields:
            add(kind, name, fields[name])
    for doc in docs:
        for path, kind in tool.json.items():
            for value in _walk(doc, path.split(".")):
                add(kind, path, value)
        for path in tool.people:
            for person in _walk(doc, path.split(".")):
                if isinstance(person, dict):
                    for key, kind in PERSON_KEYS.items():
                        if key in person:
                            add(kind, f"{path}.{key}", person[key])
    return out


def google_consent(tool: Tool, url: str, body: bytes) -> dict[str, str] | None:
    """Google's consent state in the request, e.g. {"ads": "denied", "analytics": "granted"}."""
    if not tool.google_consent:
        return None
    value = read(url, body)[0].get(tool.google_consent, "")
    if not re.fullmatch(r"G1[01][01]", value):
        return None
    word = {"1": "granted", "0": "denied"}
    return {"ads": word[value[2]], "analytics": word[value[3]]}
