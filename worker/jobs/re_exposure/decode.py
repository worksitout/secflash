"""Decodes the state formats frameworks put in a page that aren't plain JSON, so the DOM check can
read them: Next.js App Router flight data (self.__next_f.push), Nuxt 3 devalue arrays, Astro
island props, Ember's url-encoded config meta tag, Blazor's prerender comment and SvelteKit's
cached fetch bodies. ASP.NET and JSF ViewState are only base64-decoded and checked for a prefix:
never deserialized (CVE-2026-57527 hit ZAP's own ViewState add-on that way).
Uses: json, base64. Used by: worker.jobs.re_exposure.dom.
"""

import base64
import binascii
import json
import re
from typing import Any
from urllib.parse import unquote

MAX_DECODE = 2_000_000
MAX_DEPTH = 40
MAX_NODES = 50_000

_FLIGHT = re.compile(r"self\.__next_f\.push\(\[1,\s*(\"(?:[^\"\\]|\\.){0,2000000}\")\]\)")
_FLIGHT_ROW = re.compile(r"^([0-9a-f]{1,8}):(.*)$")
_BLAZOR = re.compile(r"^\s*Blazor-(?:Server|WebAssembly)-Component-State:([A-Za-z0-9+/=]{8,})\s*$")
# devalue's tagged values that just wrap another value (Vue refs, Nuxt's reactive state).
_WRAPPERS = {
    "Reactive",
    "Ref",
    "ShallowReactive",
    "ShallowRef",
    "EmptyRef",
    "EmptyShallowRef",
    "NuxtError",
    "Object",
}


def next_flight(html: str) -> list[Any] | None:
    """The JSON rows of a Next.js App Router page's flight data (React Server Components): the
    pushed strings joined in order, unescaped, split into "id:value" rows. Tagged rows (I import,
    HL hint, T text) are skipped; references ($1, $L2) stay as strings, they hold no data."""
    parts = []
    for m in _FLIGHT.finditer(html[: MAX_DECODE * 2]):
        try:
            parts.append(json.loads(m.group(1)))
        except ValueError:
            continue
    if not parts:
        return None
    rows = []
    for line in "".join(parts)[:MAX_DECODE].split("\n"):
        row = _FLIGHT_ROW.match(line)
        if not row or not row.group(2) or row.group(2)[0] not in '[{"':
            continue
        try:
            rows.append(json.loads(row.group(2)))
        except ValueError:
            continue
    return rows or None


def devalue(arr: Any) -> Any:
    """Resolve a devalue array (Nuxt 3 __NUXT_DATA__, SvelteKit data): index 0 is the root and
    every integer inside is a reference to another index."""
    if not isinstance(arr, list) or not arr:
        return arr
    seen = 0

    def at(i: Any, depth: int) -> Any:
        nonlocal seen
        seen += 1
        if (
            not isinstance(i, int)
            or i < 0
            or i >= len(arr)
            or depth > MAX_DEPTH
            or seen > MAX_NODES
        ):
            return None  # -1 undefined, -2 hole, -3 NaN, ...
        v = arr[i]
        if isinstance(v, dict):
            return {k: at(x, depth + 1) for k, x in v.items()}
        if not isinstance(v, list):
            return v
        if v and isinstance(v[0], str):
            tag, rest = v[0], v[1:]
            if tag in _WRAPPERS:
                return at(rest[0], depth + 1) if rest else None
            if tag == "Map":
                return {str(at(rest[k], depth + 1)): at(rest[k + 1], depth + 1)
                        for k in range(0, len(rest) - 1, 2)}  # fmt: skip
            if tag in ("Date", "RegExp", "BigInt", "URL"):
                return rest[0] if rest else None
            return [at(x, depth + 1) for x in rest]  # Set and unknown tags: their items
        if v and v[0] is None:  # an object without a prototype: key, value, key, value
            rest = v[1:]
            return {str(rest[k]): at(rest[k + 1], depth + 1) for k in range(0, len(rest) - 1, 2)}
        return [at(x, depth + 1) for x in v]

    return at(0, 0)


def astro_props(props: Any, depth: int = 0) -> Any:
    """Astro island props: every value is a [type, value] pair (0 plain, 1 array, 3 Date...)."""
    if depth > MAX_DEPTH:
        return None
    if isinstance(props, dict):
        return {k: astro_props(v, depth + 1) for k, v in props.items()}
    if isinstance(props, list) and len(props) == 2 and isinstance(props[0], int):
        kind, value = props
        if kind == 0:
            return astro_props(value, depth + 1) if isinstance(value, dict) else value
        if kind == 1 and isinstance(value, list):
            return [astro_props(x, depth + 1) for x in value]
        return value
    return props


def ember_config(content: str) -> Any:
    try:
        return json.loads(unquote(content[:MAX_DECODE]))
    except ValueError:
        return None


def blazor_state(comment: str) -> Any:
    """Blazor's persisted prerender state: base64 JSON whose values are base64 JSON again."""
    m = _BLAZOR.match(comment)
    if not m:
        return None
    outer = _b64_json(m.group(1))
    if isinstance(outer, dict):
        return {k: _b64_json(v) if isinstance(v, str) else v for k, v in outer.items()}
    return outer


def _b64_json(value: str) -> Any:
    try:
        return json.loads(base64.b64decode(value[:MAX_DECODE], validate=False))
    except (binascii.Error, ValueError):
        return value


def sveltekit_body(data: Any) -> Any:
    """A SvelteKit fetched response keeps its body as a JSON string: read it as data."""
    if isinstance(data, dict) and isinstance(data.get("body"), str):
        try:
            return {**data, "body": json.loads(data["body"][:MAX_DECODE])}
        except ValueError:
            return data
    return data


def viewstate(field: str, value: str) -> str | None:
    """Kind of client-side view state, judged by its first bytes only: "jsf" for a serialized
    Java object or gzip (javax.faces.ViewState), "aspnet_readable" for an unencrypted ASP.NET
    ViewState. None when it's a short server-side token or encrypted."""
    if len(value) < 40:
        return None
    try:
        head = base64.b64decode(value[:400] + "=" * (-len(value[:400]) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if field == "javax.faces.ViewState":
        return "jsf" if head.startswith((b"\xac\xed\x00\x05", b"\x1f\x8b")) else None
    if field == "__VIEWSTATE" and head.startswith(b"\xff\x01"):
        readable = re.findall(rb"[\x20-\x7e]{6,}", head)
        return "aspnet_readable" if len(readable) >= 2 else None
    return None
