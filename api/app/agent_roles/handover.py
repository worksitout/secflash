"""The hand-over each agent prompt ends with: one fenced json block, checked against its step's
schema in handover_schemas.json (a small subset of JSON Schema, checked here with the standard
library). Also finds the json block in a text and lists key paths such as "candidates[].verdict".
Uses: handover_schemas.json beside it, the standard library only (scripts/check_prompt.py loads this
file by path). Used by: scripts/check_prompt.py, tests/test_agent_roles.py.
"""

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

FILE = Path(__file__).parent / "handover_schemas.json"
JSON_BLOCK = re.compile(r"^```json[ \t]*\n(.*?)^```[ \t]*$", re.MULTILINE | re.DOTALL)
TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "boolean": (bool,),
    "array": (list,),
    "object": (dict,),
    "null": (type(None),),
}


@cache
def schemas() -> dict[str, Any]:
    return json.loads(FILE.read_text(encoding="utf-8"))


def step(name: str) -> dict[str, Any]:
    """One step's entry: title, reads and schema."""
    return schemas()["steps"][name]


def _ref(node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        node = schemas()["$defs"][node["$ref"].removeprefix("#/$defs/")]
    return node


def _is(value: Any, kind: str) -> bool:
    if kind == "integer" and isinstance(value, bool):
        return False
    return isinstance(value, TYPES[kind])


def errors(value: Any, node: dict[str, Any], path: str = "$") -> list[str]:
    """Where value breaks the schema node, one line each; [] when it fits."""
    node = _ref(node)
    out: list[str] = []
    kinds = node.get("type")
    if kinds is not None:
        kinds = [kinds] if isinstance(kinds, str) else kinds
        if not any(_is(value, k) for k in kinds):
            return [f"{path}: want {' or '.join(kinds)}, got {type(value).__name__}"]
    if "const" in node and value != node["const"]:
        out.append(f"{path}: want {node['const']!r}")
    if "enum" in node and value not in node["enum"]:
        out.append(f"{path}: {value!r} is not one of {node['enum']}")
    if isinstance(value, str) and len(value) > node.get("maxLength", len(value)):
        out.append(f"{path}: longer than {node['maxLength']} characters")
    if isinstance(value, list):
        if len(value) > node.get("maxItems", len(value)):
            out.append(f"{path}: more than {node['maxItems']} items")
        for i, item in enumerate(value):
            out += errors(item, node.get("items", {}), f"{path}[{i}]")
    if isinstance(value, dict):
        props = node.get("properties", {})
        out += [f"{path}: missing key {k}" for k in node.get("required", []) if k not in value]
        if node.get("additionalProperties") is False:
            out += [f"{path}: unknown key {k}" for k in value if k not in props]
        for k, v in value.items():
            if k in props:
                out += errors(v, props[k], f"{path}.{k}")
    return out


def check(name: str, value: Any) -> list[str]:
    """Where a hand-over object breaks its step's schema; [] when it fits."""
    return errors(value, step(name)["schema"])


def blocks(text: str) -> list[str]:
    """The contents of every ```json fenced block in a text, in order."""
    return [m.group(1) for m in JSON_BLOCK.finditer(text)]


def keys(node: dict[str, Any], prefix: str = "") -> set[str]:
    """Every key path a schema allows: "scope.in", "candidates[].verdict" and so on."""
    node = _ref(node)
    out: set[str] = set()
    if "items" in node:
        return keys(node["items"], prefix + "[]")
    for k, v in node.get("properties", {}).items():
        path = f"{prefix}.{k}" if prefix else k
        out |= {path} | keys(v, path)
    return out


def words(node: dict[str, Any]) -> set[str]:
    """Every key name and string value a schema names, for the name checks on the prompt texts."""
    node = _ref(node)
    out = {v for v in node.get("enum", []) + [node.get("const")] if isinstance(v, str)}
    if "items" in node:
        out |= words(node["items"])
    for k, v in node.get("properties", {}).items():
        out |= {k} | words(v)
    return out
