"""Agent tools in a repo's code, for the AI tab of Inventory: the functions an AI model may call,
found by how each framework declares one (Vercel AI SDK and Mastra `tool({...})`, LangChain's
`tool(...)` and DynamicStructuredTool, an MCP server's `server.tool("name")`, Python's
`@tool`, `@function_tool`, `@mcp.tool()`, `@agent.tool`). Each tool's body is read for what it
does, and a tag is given only where the code shows it: Personal data (it reads or writes a table
or field that holds people's details), Changes data (a write to a database or a POST to a
service), Money (a payment service or refunds and charges), Sends out (email, SMS, chat
messages), Reaches the internet (an HTTP call). "Fetches any address" means the address comes
straight from the tool's own input, which the model fills in. Pure: text in, tools out.
Uses: re. Used by: worker.jobs.code_ai, tests.
"""

import re
from dataclasses import dataclass, field

MAX_BODY_LINES = 200
PERSONAL, CHANGES, MONEY, SENDS, INTERNET = (
    "Personal data",
    "Changes data",
    "Money",
    "Sends out",
    "Reaches the internet",
)
TAG_ORDER = (PERSONAL, CHANGES, MONEY, SENDS, INTERNET)


@dataclass
class Tool:
    name: str
    line: int  # 1-based
    what: str = ""  # "Reads the orders table", "Calls Stripe"
    tags: list[str] = field(default_factory=list)
    fetches_input: bool = False  # an HTTP call to an address the tool takes as input


# --- where tools are declared ----------------------------------------------------------------

_JS_TOOL = re.compile(
    r"(?:^|[\s,{(])(?:const|let|var)?\s*(\w+)\s*[:=]\s*(?:await\s+)?"
    # a factory that returns the tool: `const x = ({ session }: Props) => tool({...})`
    r"(?:(?:async\s*)?\([^()]{0,300}\)\s*(?::\s*[\w<>\[\]., |]{1,80})?=>\s*)?"
    r"(?:tool|createTool|dynamicTool)\s*\(",
    re.M,
)
_JS_NAMED = re.compile(
    r"""(?:new\s+(?:DynamicStructuredTool|DynamicTool|StructuredTool)\s*\(\s*\{[^}]{0,400}?"""
    r"""\bname\s*:\s*|\b(?:server|mcp|mcpServer)\.(?:tool|registerTool)\s*\(\s*)['"`]([\w.-]+)['"`]""",
    re.S,
)
_PY_DECORATOR = re.compile(
    r"^(\s*)@(?:\w+\.)?(?:tool|function_tool|tool_plain)\b(?:\([^)]*\))?\s*\n"
    r"(?:\s*@[^\n]*\n)*\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)",
    re.M,
)
_PY_TOOL_CLASS = re.compile(r"^class\s+(\w+)\s*\(\s*(?:BaseTool|Tool)\s*\)\s*:", re.M)


def _line_of(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def _js_body(text: str, start: int) -> str:
    """From a tool's opening parenthesis to its matching close, strings skipped roughly."""
    depth, i, quote = 0, start, ""
    end = min(len(text), start + 20_000)
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = ""
        elif ch in "'\"`":
            quote = ch
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return text[start:end]


def _py_body(lines: list[str], def_line: int, indent: int) -> str:
    """The def's lines up to the next line indented no deeper than the decorator."""
    out: list[str] = []
    for raw in lines[def_line : def_line + MAX_BODY_LINES]:
        if raw.strip() and len(raw) - len(raw.lstrip()) <= indent and out:
            break
        out.append(raw)
    return "\n".join(out)


# --- what a tool does --------------------------------------------------------------------------

_COMMENT = re.compile(r"(?m)^\s*(?://|#).*$")
_TABLES = re.compile(
    r"""prisma\.(\w+)\.|\.from\(\s*['"`](\w+)['"`]\s*\)|\bdb\.(\w+)\.(?:find|insert|update|delete)"""
    r"""|\b(?:FROM|INTO|UPDATE|JOIN)\s+["`]?([A-Za-z_]\w*)|\b([A-Z]\w+)\.objects\."""
    r"""|\bcollection\(\s*['"`](\w+)['"`]\s*\)"""
)
_WRITES = re.compile(
    r"\.(?:insert|insertOne|insertMany|update|updateOne|updateMany|upsert|delete|deleteOne|"
    r"deleteMany|destroy|remove|create|save|bulkCreate)\s*\(|\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|"
    r"DELETE\s+FROM)\b|method\s*[:=]\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]|"
    r"\b(?:requests|httpx|axios)\.(?:post|put|patch|delete)\s*\(",
    re.I,
)
_PEOPLE = re.compile(
    r"\b(?:users?|customers?|profiles?|patients?|employees?|members?|contacts?|accounts?)\b"
    r"|\b(?:email|phone|address|birth_?date|date_?of_?birth|ssn|passport)\b",
    re.I,
)
_HTTP_CALL = re.compile(
    r"\b(?:fetch|axios(?:\.\w+)?|got|ky|requests\.\w+|httpx\.\w+|urlopen|aiohttp\.\w+|"
    r"session\.(?:get|post))\s*\(\s*([A-Za-z_][\w.]*)?",
)
# Services named in a tool body: (pattern, name, tag, verb).
_SERVICES: tuple[tuple[str, str, str, str], ...] = (
    (r"\bstripe\b", "Stripe", MONEY, "Calls"),
    (r"\bpaypal\b", "PayPal", MONEY, "Calls"),
    (r"\bbraintree\b", "Braintree", MONEY, "Calls"),
    (r"\badyen\b", "Adyen", MONEY, "Calls"),
    (r"\bsendgrid\b|@sendgrid/", "SendGrid", SENDS, "Sends through"),
    (r"\bnodemailer\b", "email", SENDS, "Sends"),
    (r"\bresend\b", "Resend", SENDS, "Sends through"),
    (r"\bpostmark\b", "Postmark", SENDS, "Sends through"),
    (r"\bmailgun\b", "Mailgun", SENDS, "Sends through"),
    (r"\btwilio\b", "Twilio", SENDS, "Sends through"),
    (r"\bsmtplib\b|\bsend_mail\b", "email", SENDS, "Sends"),
    (r"\bslack\b.*?\b(?:chat\.postMessage|chat_postMessage)", "Slack", SENDS, "Sends through"),
)
_MONEY_WORDS = re.compile(r"\b(?:refunds?|charges?|payouts?|invoices?|payments?)\b", re.I)


_JS_RUN = r"(?:\b(?:execute|func|handler|run)\s*:\s*|^\(\s*)(?:async\s*)?(?:function\s*)?"
_JS_DESTRUCTURED = re.compile(_JS_RUN + r"\(\s*\{([^}]*)\}")
_JS_ONE = re.compile(_JS_RUN + r"\(?\s*([A-Za-z_]\w*)\s*\)?\s*(?:=>|\{)")


def _params_js(body: str) -> set[str]:
    """Names a JS tool's run function takes: ({ url, id }), or (input) as one name."""
    m = _JS_DESTRUCTURED.search(body)
    if m:
        return {p.split(":")[0].split("=")[0].strip() for p in m.group(1).split(",") if p.strip()}
    one = _JS_ONE.search(body)
    return {one.group(1)} if one and one.group(1) not in ("async", "function") else set()


def _params_py(signature: str) -> set[str]:
    out: set[str] = set()
    for part in signature.split(","):
        name = part.split(":")[0].split("=")[0].strip().lstrip("*")
        if name and name not in ("self", "cls", "ctx", "context"):
            out.add(name)
    return out


# Modules of the services above, to find the name a file imports one as (sgMail for SendGrid).
_SERVICE_MODULES = {
    "stripe": "stripe", "@sendgrid/mail": "sendgrid", "sendgrid": "sendgrid",
    "nodemailer": "nodemailer", "resend": "resend", "postmark": "postmark",
    "mailgun.js": "mailgun", "twilio": "twilio", "@slack/web-api": "slack",
}  # fmt: skip
_JS_ALIAS = re.compile(
    r"""import\s+(?:\*\s+as\s+)?(\w+)[^'"]*?from\s+['"]([^'"]+)['"]"""
    r"""|(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"""
)


def aliases(text: str) -> dict[str, str]:
    """A file's import names for the known services: {"sgMail": "sendgrid"}."""
    out = {}
    for m in _JS_ALIAS.finditer(text):
        name, module = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        service = _SERVICE_MODULES.get(module or "")
        if name and service and name.lower() != service:
            out[name] = service
    return out


def describe(body: str, params: set[str], named: dict[str, str] | None = None) -> Tool:
    """What one tool's body does, as a Tool with no name yet. named: the file's import names
    for services, written out so the service patterns see them."""
    code = _COMMENT.sub("", body)
    for alias, service in (named or {}).items():
        code = re.sub(rf"\b{re.escape(alias)}\.", f"{service}.", code)
    tool = Tool("", 0)
    tags: set[str] = set()
    tables = [next(g for g in m.groups() if g) for m in _TABLES.finditer(code)]
    tables = [t for t in dict.fromkeys(t.lower() for t in tables) if t not in ("the", "a")]
    writes = bool(_WRITES.search(code))
    services = [
        (name, tag, verb) for pat, name, tag, verb in _SERVICES if re.search(pat, code, re.I)
    ]
    for _, tag, _ in services:
        tags.add(tag)
    if _MONEY_WORDS.search(code) and any(t == MONEY for _, t, _ in services):
        tags.add(MONEY)
    if writes:
        tags.add(CHANGES)
    if any(_PEOPLE.search(t) for t in tables) or (tables and _PEOPLE.search(code)):
        tags.add(PERSONAL)
    calls = list(_HTTP_CALL.finditer(code))
    if calls:
        tags.add(INTERNET)
        # fetch(url) with url a parameter, or fetch(input.url) with input the one parameter.
        tool.fetches_input = any(c.group(1) and c.group(1).split(".")[0] in params for c in calls)
    if tool.fetches_input:
        tool.what = "Fetches any address"
    elif services:
        name, _, verb = services[0]
        tool.what = f"{verb} {name}" + (" refunds" if re.search(r"refund", code, re.I) else "")
    elif tables:
        verb = "Changes" if writes else "Reads"
        names = tables[:2]
        tool.what = (
            f"{verb} the {names[0]} table"
            if len(names) == 1
            else f"{verb} {names[0]} and {names[1]}"
        )
    elif calls:
        tool.what = "Calls a fixed address"
    tool.tags = [t for t in TAG_ORDER if t in tags]
    return tool


def _tool_fn(body: str) -> str:
    """The part of a tool's call where its function starts: after the "(" of tool(...)."""
    return body[1:].lstrip()


def find(text: str, python: bool) -> list[Tool]:
    """Every tool one source file declares, in file order."""
    found: list[Tool] = []
    if python:
        lines = text.split("\n")
        for m in _PY_DECORATOR.finditer(text):
            line = _line_of(text, m.start(2))
            body = _py_body(lines, line - 1, len(m.group(1)))
            tool = describe(body, _params_py(m.group(3)))
            tool.name, tool.line = m.group(2), line
            found.append(tool)
        for m in _PY_TOOL_CLASS.finditer(text):
            line = _line_of(text, m.start())
            tool = describe(_py_body(lines, line - 1, 0), set())
            tool.name, tool.line = m.group(1), line
            found.append(tool)
        return found
    named = aliases(text)
    for m in _JS_TOOL.finditer(text):
        body = _js_body(text, m.end() - 1)
        tool = describe(body, _params_js(_tool_fn(body)), named)
        tool.name, tool.line = m.group(1), _line_of(text, m.start(1))
        found.append(tool)
    for m in _JS_NAMED.finditer(text):
        body = _js_body(text, text.rfind("(", 0, m.start(1)))
        tool = describe(body, _params_js(_tool_fn(body)), named)
        tool.name, tool.line = m.group(1), _line_of(text, m.start(1))
        found.append(tool)
    found.sort(key=lambda t: t.line)
    return found
