"""SecFlash's own line rules for input that ends up run or queried as text: a MongoDB $where
text with a value put into it, request data handed to a call that runs text as code or as an
expression (JavaScript: eval, new Function, vm, mathjs, notevil, safe-eval; also fixed code in
vm that runs or, with js-yaml below 4, loads a value the sandbox object hands it), and request data
put into the text of an XPath query or an LDAP search filter (Python, JavaScript). Each rule
is written from the language's and the library's own documentation; none comes from another
scanner's rule set.
Uses: re, .own (Module), .own_follow (Source, Found), .own_text.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Iterator

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Call, Found, Source, pairs
from worker.jobs.code_patterns.own_text import calls_of

# --- MongoDB $where text with a value in it ---------------------------------------------------

_WHERE = re.compile(r"(?:(?<![\w$'\"])|['\"])\$where['\"]?\s*(?P<colon>:)\s*")
_JS_PUT_IN = re.compile(r"\$\{\s*([A-Za-z_$][\w$]*)\s*\}|\+\s*([A-Za-z_$][\w$]*)(?![\w$(.])")


def _is_parameter(src: Source, name: str, at: int) -> bool:
    """Whether a function above the place takes the name as a parameter and nothing in between
    gives it another value."""
    if src.assignments(name, at):
        return False
    n = re.escape(name)
    takes = re.compile(
        rf"\((?:[^()]*[,\s(])?{n}\s*(?:[:=][^()]*|,[^()]*)?\)\s*(?::[^=\n{{]+)?(?:=>|\{{)"
    )
    return bool(takes.search(src.window(src.line(at), 150)))


def _js_where(src: Source) -> Iterator[Found]:
    """$where runs its text as JavaScript inside the database: a value joined into it is code.
    Followed from the request it is the finding with its flow; a value the function was handed
    (the request is read by the caller) is the pattern without the proof."""
    for m in _WHERE.finditer(src.clean):
        if not src.is_code(m.start("colon")):
            continue
        start = m.end()
        if src.bare[start : start + 1] == "`":
            close = src.clean.find("`", start + 1)
            end = close + 1 if close > 0 else start
        else:
            line_end = src.bare.find("\n", start)
            end = line_end if line_end >= 0 else len(src.bare)
        if origin := src.dirty(start, end):
            yield src.found("own-js-nosql", m.start("colon"), origin)
            continue
        names = [a or b for a, b in _JS_PUT_IN.findall(src.bare[start:end])]
        if any(_is_parameter(src, name, start) for name in names if name != "this"):
            yield src.found("own-js-nosql-where", m.start("colon"))


# --- request data run as code or as an expression ---------------------------------------------

_JS_RUNS = (
    r"eval|safeEval|new\s+Function|new\s+vm\s*\.\s*Script"
    r"|vm\s*\.\s*(?:runInContext|runInNewContext|runInThisContext|compileFunction)"
)
_JS_MATH = r"|(?:mathjs|math)\s*\.\s*(?:eval|evaluate|compile)"
_JS_MATH_USED = re.compile(r"['\"]mathjs['\"]")
_JS_WHOLE = re.compile(r"new\s+Function")  # every argument is code; of the others, the first


# An entry of the app's own table picked by a key: RULES[req.body.kind] || RULES.usual.
_JS_PICKED = re.compile(
    r"\s*(?!(?:req|request|ctx|body|query|params|headers|cookies)\b)[A-Za-z_$][\w$]*(?:\.[\w$]+)*"
    r"\[[^\]\n]*\]\s*(?:(?:\|\||\?\?)[^\n]*)?"
)


def _picked(src: Source, a: int, b: int) -> bool:
    """Whether the expression, or what its name was given, is a lookup in a table."""
    if _JS_PICKED.fullmatch(src.bare, a, b):
        return True
    name = re.fullmatch(r"\s*([A-Za-z_$][\w$]*)\s*", src.bare[a:b])
    given = src.assignments(name.group(1), a)[:1] if name else []
    return any(_JS_PICKED.fullmatch(src.bare[va:vb].rstrip("; \t")) for _, va, vb, _ in given)


def _js_code(src: Source) -> Iterator[Found]:
    words = _JS_RUNS + (_JS_MATH if _JS_MATH_USED.search(src.clean) else "")
    for call in src.calls(re.compile(rf"(?<![\w$.])(?:{words})\s*\(")):
        args = call.args if _JS_WHOLE.match(src.bare, call.start) else call.args[:1]
        for a, b in args:
            if _picked(src, a, b):
                continue
            if origin := src.dirty(a, b):
                yield src.found("own-js-code", call.start, origin)
                break
        else:
            if origin := _sandboxed(src, call):
                yield src.found("own-js-code", call.start, origin)


# vm with fixed code that runs a value the sandbox object hands it: vm.runInContext(
# 'safeEval(orderLinesData)', { safeEval, orderLinesData }). In the code text, a call that runs
# its argument as code (or, with js-yaml below 4, builds objects from it) on a sandbox name.
_VM_SANDBOXED = re.compile(r"vm\s*\.\s*(?:runInContext|runInNewContext)\s*\(")
_RUNS_ARG = (
    r"(?<![\w$.])(?:eval|safeEval|Function|setTimeout|setInterval)\s*\(\s*([A-Za-z_$][\w$]*)"
)
_YAML_ARG = r"|(?<![\w$])\w*[Yy]aml\w*\s*\.\s*load(?:All)?\s*\(\s*([A-Za-z_$][\w$]*)"


def _sandboxed(src: Source, call: Call) -> int:
    if len(call.args) < 2 or not _VM_SANDBOXED.match(src.bare, call.start):
        return 0
    code = src.literal(*call.args[0])
    if code is None:
        return 0
    rx = _RUNS_ARG + (_YAML_ARG if src.repo is not None and src.repo.js_yaml_old else "")
    run = {a or b for a, b in re.findall(rx, code)}
    sandbox = call.args[1]
    name = re.fullmatch(r"\s*([\w$]+)\s*", src.bare[slice(*sandbox)])
    if name:  # a name given an object literal above
        for _, va, vb, _ in src.assignments(name.group(1), call.start)[:1]:
            sandbox = (va, vb)
    if not src.bare[slice(*sandbox)].lstrip().startswith("{"):
        return 0
    for key, value in pairs(src, sandbox):
        entry = key or src.bare[slice(*value)].strip()
        if entry in run and (origin := src.dirty(*value)):
            return origin
    return 0


# --- request data in an XPath query or an LDAP filter (Python) --------------------------------

_PY_XML = re.compile(r"lxml|elementpath|\betree\b|ElementTree")
_PY_XPATH = re.compile(
    r"(?:\.\s*xpath|(?<![\w])(?:XPath|ETXPath)|elementpath\s*\.\s*(?P<second>select|iter_select))"
    r"\s*\("
)
_PY_LDAP = re.compile(r"\.\s*(?:(?P<third>search_s|search_st|search_ext|search_ext_s)|search)\s*\(")
_PY_FILTER = re.compile(r"\s*(?:search_filter|filterstr)\s*=(?!=)\s*")
_LDAP_CLEAN = calls_of(r"(?:[\w.]*[._])?escape_\w+")


_XPATH_CLEAN = calls_of(r"(?:[\w.]*[._])?escape\w*|(?:[\w.]*\.)?quoteattr")
# The quote mark that would end the value in the query: refused above, or replaced.
_QUOTE = r"""(?:'\\''|"'"|'"'|"\\"")"""
_QUOTE_REFUSED = re.compile(rf"\bif\s+{_QUOTE}\s+in\s+\w")
_QUOTE_REPLACED = re.compile(rf"\.\s*replace\s*\(\s*{_QUOTE}")


def _quotes_handled(src: Source, a: int, b: int) -> bool:
    """Whether the query's text, or the lines that build it, deal with a quote mark in the
    value: a check that turns such a value away, or a replace of the mark."""
    name = re.fullmatch(r"\s*([A-Za-z_]\w*)\s*", src.bare[a:b])
    spans = [(a, b)]
    spans += [(va, vb) for _, va, vb, _ in src.assignments(name.group(1), a)[:1]] if name else []
    if any(_QUOTE_REPLACED.search(src.clean, va, vb) for va, vb in spans):
        return True
    return bool(_QUOTE_REFUSED.search(src.window(src.line(a), 12, clean=True)))


def _py_xpath(src: Source) -> Iterator[Found]:
    if not _PY_XML.search(src.clean):
        return
    calls = {call.start: call for call in src.calls(_PY_XPATH)}
    for m in _PY_XPATH.finditer(src.bare):
        call = calls.get(m.start())
        if call is None:
            continue
        args = call.args[1:2] if m.group("second") else call.args[:1]
        for a, b in args:
            if _quotes_handled(src, a, b):
                continue
            if origin := src.dirty(a, b, _XPATH_CLEAN):
                yield src.found("own-py-xpath", call.start, origin)


# JavaScript: the xpath package's calls, and text that is an XPath with a value put inside a
# [...] condition (the query is often run by a service in another file).
_JS_XPATH = re.compile(r"(?<![\w$.])xpath\s*\.\s*(?:select1?|evaluate|parse)\s*\(")
_JS_XPATH_TEXT = re.compile(r"`\s*//?[A-Za-z*@][^`\n]*\[[^`\]\n]*\$\{[^`\n]*\][^`\n]*`")


def _js_xpath(src: Source) -> Iterator[Found]:
    for call in src.calls(_JS_XPATH):
        if call.args and (origin := src.dirty(*call.args[0])):
            yield src.found("own-js-xpath", call.start, origin)
    for m in _JS_XPATH_TEXT.finditer(src.clean):
        if src.is_code(m.start()) and (origin := src.dirty(m.start(), m.end())):
            yield src.found("own-js-xpath", m.start(), origin)


# JavaScript: text that is an LDAP filter, (&(objectClass=x)(uid=...)) or (uid=...), with a
# value put in (the search is often run by a directory helper in another file).
_LDAP_NAMES = r"uid|cn|sn|mail|ou|dc|sAMAccountName|userPrincipalName|objectClass|memberOf|member"
_JS_LDAP_TEXT = re.compile(
    rf"(?P<q>[`'\"])\((?:[&|!]\([^`'\"\n]*|{_LDAP_NAMES})=(?:\$\{{|(?P=q)\s*\+)"
)


_JS_LDAP_CLEAN = calls_of(r"(?:[\w$.]*\.)?[\w$]*[Ee]scape[\w$]*")


def _js_ldap(src: Source) -> Iterator[Found]:
    for m in _JS_LDAP_TEXT.finditer(src.clean):
        if not src.is_code(m.start()):
            continue
        end = src.statement(m.start())[1]
        if origin := src.dirty(m.start(), end, _JS_LDAP_CLEAN):
            yield src.found("own-js-ldap", m.start(), origin)


def _py_ldap(src: Source) -> Iterator[Found]:
    if not re.search(r"\bldap3?\b", src.clean):
        return
    spans = {call.start: call for call in src.calls(_PY_LDAP)}
    for m in _PY_LDAP.finditer(src.bare):
        call = spans.get(m.start())
        if call is None:
            continue
        index = 2 if m.group("third") else 1
        named = [(k.end(), b) for a, b in call.args if (k := _PY_FILTER.match(src.bare, a, b))]
        for a, b in named or call.args[index : index + 1]:
            if origin := src.dirty(a, b, _LDAP_CLEAN):
                yield src.found("own-py-ldap", call.start, origin)


MODULE = Module(
    checks={"js": (_js_where, _js_code, _js_xpath, _js_ldap), "python": (_py_xpath, _py_ldap)},
    words={
        "js": r"\$where|eval|Function|vm\s*\.|mathjs|xpath|\(&\(|\(\|\(|[Ll]dap|LDAP",
        "python": r"xpath|XPath|elementpath|ldap",
    },
)
