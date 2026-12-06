"""Reads the upstream files scripts/build_model_data.py downloads: CodeQL's model data files (JSON
with comments, a few still YAML) and Pysa's taint stubs, and turns their source and sink rows
into the columns of worker/data/models. Holds the tables of which upstream kinds are kept.
Uses: the standard library. Used by: scripts/build_model_data.py, tests/test_model_data.py.
"""

import json
import re
from collections import Counter
from typing import Any

# The weaknesses kept, and nothing else: each one files under a category of
# worker/jobs/code_patterns/rules.py (worker/model_data.py says which; a test checks it).
CODEQL_SINKS = {
    "sql-injection": "sql",
    "command-injection": "shell",
    "path-injection": "path",
    "request-forgery": "ssrf",
    "html-injection": "xss",
    "js-injection": "xss",
    "url-redirection": "redirect",
    "unsafe-deserialization": "deserialize",
    "code-injection": "code",
    "groovy-injection": "code",
    "mvel-injection": "code",
    "ognl-injection": "code",
    "jexl-injection": "code",
    "jndi-injection": "code",
    "bean-validation": "code",
    "template-injection": "template",
    "nosql-injection": "nosql",
    "mongodb.sink": "nosql",
    "request-url": "ssrf",
    "ldap-injection": "ldap",
    "xpath-injection": "xpath",
    "xxe": "xxe",
}
CODEQL_SOURCES = {"remote": "remote", "request": "remote"}
PYSA_SINKS = {
    "SQL": "sql",
    "RemoteCodeExecution": "code",
    "ExecImportSink": "code",
    "ExecArgSink": "shell",
    "ExecDeserializationSink": "deserialize",
    "FileContentDeserializationSink": "deserialize",
    "FileSystem_ReadWrite": "path",
    "FileSystem_Other": "path",
    "Redirect": "redirect",
    "HTTPClientRequest": "ssrf",
    "HTTPClientRequest_URI": "ssrf",
    "XSS": "xss",
    "XMLParser": "xxe",
    "ServerSideTemplateInjection": "template",
    "LDAPInjection": "ldap",
}
PYSA_SOURCES = {
    name: "remote"
    for name in (
        "UserControlled",
        "UserControlled_Payload",
        "UserControlled_Parameter",
        "UserControlled_Meta",
        "Cookies",
        "HeaderData",
        "URL",
        "DataFromGET",
        "DataFromPOST",
    )
}
COLUMNS = (
    "role",  # source | sink
    "kind",  # ours: remote, or the weakness (sql, shell, path ...)
    "upstream",  # the kind as the upstream file names it
    "package",  # library, module or crate
    "type",  # class, or the upstream type name
    "member",  # function, method or attribute
    "signature",  # Java and C# only: the overload
    "at",  # which argument, or the return value
    "path",  # the upstream access path, where there is one
    "subtypes",  # whether classes that inherit count too
    "provenance",  # manual, or how upstream generated it
    "origin",  # codeql | pysa
    "file",  # index into "files"
)
Row = dict[str, Any]


# --- reading CodeQL's model data files ----------------------------------------------------------


def strip_comments(text: str) -> str:
    """JSON text without its // and /* */ comments (the model files carry them)."""
    out: list[str] = []
    i, in_string = 0, False
    while i < len(text):
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\":
                out.append(text[i + 1])
                i += 1
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
            out.append(ch)
        elif text.startswith("//", i):
            end = text.find("\n", i)
            if end < 0:
                break
            i = end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


_BARE = {"true": True, "false": False, "null": None, "~": None}


def _flow_row(text: str) -> list[Any]:
    """One YAML row written as [a, 'b', "c", true]."""
    if not text.startswith("["):
        raise ValueError(f"not a row: {text}")
    items: list[Any] = []
    i = 1
    while True:
        while text[i] in " \t":
            i += 1
        if text[i] == "]":
            break
        if text[i] == "'":
            end = i + 1
            while True:
                end = text.index("'", end)
                if text[end + 1 : end + 2] != "'":
                    break
                end += 2
            items.append(text[i + 1 : end].replace("''", "'"))
            i = end + 1
        elif text[i] == '"':
            end = i + 1
            while text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            items.append(json.loads(text[i : end + 1]))
            i = end + 1
        else:
            end = i
            while text[end] not in ",]":
                end += 1
            word = text[i:end].strip()
            items.append(_BARE.get(word, word))
            i = end
        while text[i] in " \t":
            i += 1
        if text[i] == ",":
            i += 1
        elif text[i] != "]":
            raise ValueError(f"not a row: {text}")
    rest = text[i + 1 :].strip()
    if rest and not rest.startswith("#"):
        raise ValueError(f"text after a row: {text}")
    return items


def read_yaml_models(text: str) -> list[tuple[str, list[Any]]]:
    """(extensible, row) of a .model.yml file: the one shape those files have, not YAML at large."""
    rows: list[tuple[str, list[Any]]] = []
    extensible = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        named = re.match(r"(?:-\s+)?(\w+):\s*(.*)$", line)
        if named and not line.startswith("- ["):
            key, value = named.group(1), named.group(2).split(" #")[0].strip()
            if key == "extensible":
                extensible = value.strip("'\"")
            elif key not in {"extensions", "addsTo", "pack", "data"}:
                raise ValueError(f"unexpected line: {line}")
        elif line.startswith("- ["):
            rows.append((extensible, _flow_row(line[2:])))
        else:
            raise ValueError(f"unexpected line: {line}")
    return rows


def read_models(path: str, body: bytes) -> list[tuple[str, list[Any]]]:
    """(extensible, row) of a model data file: sourceModel, sinkModel, packageGrouping ..."""
    text = body.decode("utf-8")
    if path.endswith(".yml"):
        return read_yaml_models(text)
    document = json.loads(strip_comments(text))
    rows: list[tuple[str, list[Any]]] = []
    for extension in document.get("extensions") or []:
        extensible = extension["addsTo"]["extensible"]
        rows.extend((extensible, row) for row in extension.get("data") or [])
    return rows


def _tokens(path: str) -> list[str]:
    """An access path split at its dots, the ones outside brackets."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(path):
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        elif ch == "." and depth == 0:
            out.append(path[start:i])
            start = i + 1
    out.append(path[start:])
    return [t for t in out if t]


_NAMED = re.compile(r"(?:Member|Method|Attribute)\[(.*)\]$")


def split_path(path: str) -> tuple[str, str]:
    """(member, at) of an access path: the last named member that something is passed to or
    comes back from, and the part after it. Member[a].Member[b].Argument[0] -> ("b",
    "Argument[0]")."""
    tokens = _tokens(path)
    named = [i for i, token in enumerate(tokens) if _NAMED.match(token)]
    if not named:
        return "", path
    called = [i for i in named if i + 1 < len(tokens)]
    at = called[-1] if called else named[-1]
    match = _NAMED.match(tokens[at])
    return (match.group(1) if match else ""), ".".join(tokens[at + 1 :])


def _package_of(lang: str, type_name: str) -> str:
    """The library a type name belongs to: mcp.server.Server -> mcp, Mysql2::Client -> Mysql2,
    mongoose.Model -> mongoose (an npm name may hold dots itself, so only a last part that reads
    as a type, Capitalised or ~marked, is cut off)."""
    name = type_name.rstrip("!")
    if lang == "python":
        return name.split(".")[0]
    if lang == "ruby":
        return name.split("::")[0]
    head, dot, last = name.rpartition(".")
    return head if dot and "/" not in last and (last[:1].isupper() or last[:1] == "~") else name


def _kind(table: dict[str, str], upstream: str) -> str:
    return table.get(str(upstream).split("[")[0], "")


def codeql_rows(
    lang: str, rows: list[tuple[str, list[Any]]], dropped: Counter[str]
) -> tuple[list[Row], dict[str, list[str]]]:
    """The source and sink rows of one model file, in our columns, and its package groups."""
    out: list[Row] = []
    groups: dict[str, list[str]] = {}
    for extensible, row in rows:
        if extensible == "packageGrouping":
            groups.setdefault(str(row[0]), []).append(str(row[1]))
            continue
        if extensible not in {"sourceModel", "sinkModel"}:
            continue
        role = "source" if extensible == "sourceModel" else "sink"
        table = CODEQL_SOURCES if role == "source" else CODEQL_SINKS
        if len(row) == 3:  # JavaScript, Python, Ruby: type, access path, kind
            upstream = row[2]
            member, at = split_path(str(row[1]))
            entry = {
                "package": _package_of(lang, str(row[0])),
                "type": row[0],
                "member": member,
                "at": at,
                "path": row[1],
                "provenance": "manual",
            }
        elif len(row) == 4:  # Rust: path of the function, access, kind, provenance
            upstream = row[2]
            name = str(row[0])
            inner = re.match(r"<(.*?)(?: as .*)?>::(\w+)$", name)
            crate = re.search(r"[A-Za-z_]\w*", name)
            entry = {
                "package": crate.group(0) if crate else "",
                "type": inner.group(1) if inner else "",
                "member": inner.group(2) if inner else name.rsplit("::", 1)[-1],
                "at": row[1],
                "path": name,
                "provenance": row[3],
            }
        elif len(row) == 9:  # Java, C#, Go
            upstream = row[7]
            entry = {
                "package": row[0],
                "type": row[1],
                "subtypes": bool(row[2]),
                "member": row[3],
                "signature": row[4],
                "at": row[6],
                "provenance": row[8],
            }
        else:
            dropped[f"{role} row with {len(row)} columns"] += 1
            continue
        kind = _kind(table, upstream)
        if not kind:
            dropped[f"{role} {upstream}"] += 1
            continue
        out.append({"role": role, "kind": kind, "upstream": upstream, "origin": "codeql", **entry})
    return out, groups


# --- reading Pysa's taint stubs -----------------------------------------------------------------

_SKIP_WORDS = ("if ", "elif ", "else:", "@", "import ", "from ")
_TAINT = re.compile(r"Taint(Source|Sink)\[")


def _closing(text: str, start: int) -> int:
    """Where the bracket opened at start closes."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] in "([":
            depth += 1
        elif text[i] in ")]":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError(f"unclosed bracket: {text[start : start + 60]}")


def _split_top(text: str) -> list[str]:
    """Split at the commas outside brackets."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(text[start:i])
            start = i + 1
    out.append(text[start:])
    return [part.strip() for part in out if part.strip()]


def taint_kinds(annotation: str) -> list[tuple[str, str]]:
    """(source|sink, kind name) for every TaintSource[...] and TaintSink[...] in an annotation.
    Via..., ParameterPath and the like inside the brackets are features, not kinds."""
    found: list[tuple[str, str]] = []
    for match in _TAINT.finditer(annotation):
        end = _closing(annotation, match.end() - 1)
        for item in _split_top(annotation[match.end() : end]):
            name = re.match(r"[A-Za-z_]\w*", item)
            if name and "[" not in item:
                found.append((match.group(1).lower(), name.group(0)))
    return found


def _statements(text: str) -> list[str]:
    """The stub's statements, one per item: comments dropped, bracketed lines joined."""
    out: list[str] = []
    held = ""
    depth = 0
    for raw in text.splitlines():
        line = re.sub(r"\s+#.*$|^\s*#.*$", "", raw).strip()
        if not line:
            continue
        held = f"{held} {line}".strip()
        depth += sum(line.count(c) for c in "([") - sum(line.count(c) for c in ")]")
        if depth <= 0:
            out.append(held)
            held, depth = "", 0
    if held:
        out.append(held)
    return out


def pysa_rows(text: str, dropped: Counter[str]) -> list[Row]:
    """The source and sink rows of one .pysa stub. ModelQuery blocks (models found by a search
    of the app's own code) describe no fixed library call and are passed over."""
    out: list[Row] = []

    def add(qualified: str, at: str, annotation: str) -> None:
        module, _, member = qualified.rpartition(".")
        for role, upstream in taint_kinds(annotation):
            kind = (PYSA_SOURCES if role == "source" else PYSA_SINKS).get(upstream, "")
            if not kind:
                dropped[f"{role} {upstream}"] += 1
                continue
            out.append(
                {
                    "role": role,
                    "kind": kind,
                    "upstream": upstream,
                    "package": qualified.split(".")[0],
                    "type": module,
                    "member": member,
                    "at": at,
                    "provenance": "manual",
                    "origin": "pysa",
                }
            )

    for statement in _statements(text):
        if statement.startswith(_SKIP_WORDS) or statement.startswith("ModelQuery"):
            continue
        function = re.match(r"(?:async\s+)?def\s+([\w.]+)\s*\(", statement)
        if function:
            end = _closing(statement, function.end() - 1)
            for parameter in _split_top(statement[function.end() : end]):
                name, colon, annotation = parameter.partition(":")
                if colon:
                    add(function.group(1), name.strip().lstrip("*"), annotation.split("=")[0])
            returned = re.match(r"\s*->\s*(.*?):\s*\.\.\.\s*$", statement[end + 1 :])
            if returned:
                add(function.group(1), "return", returned.group(1))
            continue
        klass = re.match(r"class\s+([\w.]+)\s*\((.*)\)\s*:", statement)
        if klass:
            add(klass.group(1), "class", klass.group(2))
            continue
        attribute = re.match(r"([\w.]+)\s*:\s*(.*?)(?:\s*=\s*\.\.\.)?$", statement)
        if attribute:
            add(attribute.group(1), "attribute", attribute.group(2))
            continue
        dropped["pysa statement not read"] += 1
    return out
