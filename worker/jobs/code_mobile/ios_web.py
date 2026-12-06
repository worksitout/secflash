"""iOS rules over Swift and Objective-C about what comes into the app from outside, read as text:
web views (file access switched on through allowFileAccessFromFileURLs or
allowUniversalAccessFromFileURLs, the retired UIWebView, a script message handler on a web view
that loads pages from the network, loadHTMLString of text built from a variable with no base
address or a web address as one, evaluateJavaScript with a variable pasted inside quotes), a link
opened in the app (application(_:open:options:), scene(_:openURLContexts:), onOpenURL) whose query
or path goes straight to a web view, a network request or a file path with no check, a secret
copied to the clipboard, NSKeyedUnarchiver reading objects that came over the network or the
clipboard without the secure-coding form, and a Face ID or Touch ID prompt whose yes only flips
a flag or opens a screen in a file that never touches the Keychain (info).
Uses: re, worker.jobs.code_mobile (ios_read, ios_rules, names), worker.jobs.code_patterns
(own_follow.Source). Used by: worker.jobs.code_mobile.ios_code.
"""

import re
from collections.abc import Iterator

from core.findings import Severity
from worker.jobs.code_mobile.ios_read import (
    Hit,
    Rule,
    body,
    given,
    labeled,
    message,
    parts,
    value_of,
)
from worker.jobs.code_mobile.ios_rules import constant
from worker.jobs.code_mobile.names import secret_names
from worker.jobs.code_patterns.own_follow import Source
from worker.jobs.code_patterns.own_text import close_of

FILES = "webview_files"
SCRIPT = "webview_script"
LINK = "deep_link"
CLIPBOARD = "clipboard"
UNARCHIVE = "unarchive"
BIOMETRIC = "biometric_only"
MEDIUM, INFO = Severity.medium, Severity.info

# --- web views --------------------------------------------------------------------------------
_FILE_KEY = re.compile(r'@?"(allow(?:Universal|File)AccessFromFileURLs)"')
_TRUE = re.compile(r"\b(?:true|YES)\b|@\(?\s*YES|NSNumber\s*\(\s*value\s*:\s*true")
_UIWEBVIEW = re.compile(r"\bUIWebView\b")
_HANDLER = re.compile(r"\.\s*add(?:ScriptMessageHandler)?\s*\(")
_OBJC_HANDLER = re.compile(r"\baddScriptMessageHandler\s*:")
_CONTROLLER = re.compile(r"(?i)contentController|userContentController")
_LOAD = re.compile(r"\.\s*load\s*\(|\bloadRequest\s*:")
_BUNDLED = re.compile(
    r"Bundle\s*\.\s*main|NSBundle\s+mainBundle|fileURLWithPath|file://|forResource|bundleURL"
    r"|documentDirectory|NSDocumentDirectory"
)
_HTML = re.compile(r"\.\s*loadHTMLString\s*\(")
_OBJC_HTML = re.compile(r"\bloadHTMLString\s*:")
_REMOTE = re.compile(r"(?:URL\s*\(\s*string\s*:|URLWithString\s*:)\s*@?\"https?://")
_JS = re.compile(r"\.\s*evaluateJavaScript\s*\(")
_OBJC_JS = re.compile(r"\b(?:evaluateJavaScript|stringByEvaluatingJavaScriptFromString)\s*:")
_QUOTED_HOLE = re.compile(r"(?:'|\\\")\s*\\\(\s*([A-Za-z_][\w.]*)\s*\)\s*(?:'|\\\")")
_QUOTED_JOIN = re.compile(r"(?:'|\\\")\"\s*\+\s*([A-Za-z_][\w.]*)\s*\+\s*\"(?:'|\\\")")
_QUOTED_FORMAT = re.compile(r"(?:'|\\\")%@(?:'|\\\")")
_SAFE_NAME = re.compile(r"(?i)json|escap|encod|saniti|base64|quoted")
_OUTSIDE_TEXT = re.compile(
    r"\.\s*text\b|\btext\s*\]|[tT]extField|searchBar|\bquery\b|queryItems|message\s*\.\s*body"
    r"|\.\s*userInfo\b|UIPasteboard|generalPasteboard|absoluteString|\binput\b"
)
_JOINED = re.compile(r"\\\(|\+|String\s*\(\s*format\s*:|stringWithFormat\s*:|appending")
_VALUE = re.compile(r"\\\(\s*([A-Za-z_][\w.]*)|\+\s*([A-Za-z_][\w.]*)|,\s*([A-Za-z_][\w.]*)")


def _file_access(src: Source) -> Iterator[Hit]:
    for m in _FILE_KEY.finditer(src.clean):
        a, b = src.statement(m.start())
        if src.is_code(m.start()) and _TRUE.search(src.bare[a:b]):
            what = f"a web view is allowed to read local files ({m.group(1)})"
            yield FILES, m.start(), what, MEDIUM
    old = _UIWEBVIEW.search(src.bare)
    if old:
        what = (
            "a UIWebView, which Apple has retired and which lets a page from a file read other "
            "files"
        )
        yield FILES, old.start(), what, INFO


def _loads_from_network(src: Source) -> bool:
    """Whether the file loads a page into a web view that is not one bundled with the app."""
    for m in _LOAD.finditer(src.bare):
        a, b = src.statement(m.start())
        span = message(src, m.start()) if m.group(0).startswith("load") else None
        if span:
            a, b = span
        text = src.clean[a:b]
        arg = re.search(r"URLRequest\s*\(\s*url\s*:\s*([A-Za-z_]\w*)\s*[)!]", text)
        if arg:  # the address is a variable: what was it given?
            start = a + arg.start(1)
            va, vb = value_of(src, start, start + len(arg.group(1)), hops=2)
            text += src.clean[va:vb]
        if not _BUNDLED.search(text):
            return True
    return False


def _bridges(src: Source) -> Iterator[Hit]:
    found: list[int] = []
    for call in src.calls(_HANDLER):
        start = src.statement(call.start)[0]
        if "name" in labeled(src, call.args) and _CONTROLLER.search(src.bare[start : call.start]):
            found.append(call.start)
    for m in _OBJC_HANDLER.finditer(src.bare):
        span = message(src, m.start())
        if span and "name" in parts(src, span)[1]:
            found.append(span[0])
    if found and _loads_from_network(src):
        what = "a web view that loads pages from the network gets a bridge into the app's code"
        yield FILES, found[0], f"{what} (script message handler)", MEDIUM


def _joined_value(src: Source, a: int, b: int) -> str:
    """The first variable that is not a constant joined into a text, following one name back."""
    a, b = value_of(src, a, b, hops=2)
    code = src.bare[a:b]
    if not _JOINED.search(code):
        return ""
    for m in _VALUE.finditer(code):
        name = next(g for g in m.groups() if g)
        if not constant(src, name):
            return name
    return ""


def _base(src: Source, span: tuple[int, int] | None) -> str:
    """ "none", "web" or "" (a file, the bundle, or something this rule can't tell)."""
    if span is None:
        return ""
    text = src.clean[span[0] : span[1]].strip()
    if text in ("nil", "NULL"):
        return "none"
    va, vb = value_of(src, *span, hops=2)
    return "web" if _REMOTE.search(src.clean[va:vb]) else ""


def _html(src: Source) -> Iterator[Hit]:
    places: list[tuple[int, tuple[int, int] | None, tuple[int, int] | None]] = []
    for call in src.calls(_HTML):
        args = labeled(src, call.args)
        places.append((call.start, args.get("0"), args.get("baseURL")))
    for m in _OBJC_HTML.finditer(src.bare):
        span = message(src, m.start())
        if span:
            args = parts(src, span)[1]
            places.append((span[0], args.get("loadHTMLString"), args.get("baseURL")))
    for at, html, base in places:
        name = _joined_value(src, *html) if html else ""
        where = _base(src, base)
        if name and where:
            origin = (
                "with no base address" if where == "none" else "with a web address as its origin"
            )
            what = f"loadHTMLString shows a page built from {name} {origin}"
            yield SCRIPT, at, what, MEDIUM if where == "web" else INFO


def _script(src: Source) -> Iterator[Hit]:
    spans: list[tuple[int, tuple[int, int]]] = []
    for call in src.calls(_JS):
        if call.args:
            spans.append((call.start, call.args[0]))
    for m in _OBJC_JS.finditer(src.bare):
        span = message(src, m.start())
        arg = parts(src, span)[1].get(m.group(0).rstrip(": ")) if span else None
        if span and arg:
            spans.append((span[0], arg))
    for at, (a, b) in spans:
        va, vb = value_of(src, a, b, hops=2)
        text = src.clean[va:vb]
        names = [m.group(1) for rx in (_QUOTED_HOLE, _QUOTED_JOIN) for m in rx.finditer(text)]
        if _QUOTED_FORMAT.search(text):
            names += re.findall(r",\s*([A-Za-z_][\w.]*)", src.bare[va:vb])
        for name in names:
            if _SAFE_NAME.search(name) or constant(src, name):
                continue
            # Only text that visibly comes from outside: a text field, a link, a message.
            if _OUTSIDE_TEXT.search(given(src, name, va)):
                what = f"evaluateJavaScript runs script with {name} pasted inside quotes"
                yield SCRIPT, at, what, INFO
                break


# --- links opened in the app ------------------------------------------------------------------
_HANDLERS = re.compile(
    r"\bfunc\s+application\s*\([^)]*?\bopen\s+(?P<a>\w+)\s*:\s*URL\b"
    r"|\bfunc\s+application\s*\([^)]*?\bhandleOpen\s+(?P<b>\w+)\s*:\s*URL\b"
    r"|\bfunc\s+scene\s*\([^)]*?\bopenURLContexts\s+(?P<c>\w+)\s*:"
    r"|\.\s*onOpenURL\s*(?:\(\s*perform\s*:\s*)?\{\s*(?P<d>\w+)\s+in\b"
    r"|(?m:^)[ \t]*-\s*\(\s*BOOL\s*\)\s*application\s*:[^{;]*?\b(?:openURL|handleOpenURL)\s*:"
    r"\s*\(\s*NSURL\s*\*\s*\)\s*(?P<e>\w+)"
)
_PARTS = (
    r"query|queryItems|parameterString|path|pathComponents|lastPathComponent|fragment"
    r"|absoluteString|resourceSpecifier|host"
)
_SINKS = (
    ("a web view", re.compile(r"\.\s*load\s*\(|\bloadRequest\s*:|loadHTMLString")),
    (
        "a network request",
        re.compile(
            r"\bdataTask(?:WithURL|WithRequest)?\s*[(:]|\bdownloadTask\w*\s*[(:]|\bAF\s*\.\s*request"
            r"|Alamofire\s*\.\s*request|NSURLConnection|URLSession\s*\.\s*shared\s*\.\s*data\s*\("
        ),
    ),
    (
        "a file path",
        re.compile(
            r"contentsOfFile|fileURLWithPath|FileManager|NSFileManager|removeItem|createFile"
            r"|dataWithContentsOfFile|contentsAtPath|fileHandleFor\w+"
        ),
    ),
)
_ASSIGN = re.compile(
    r"(?:\b(?:let|var)\s+|\*\s*)?(?P<name>[A-Za-z_]\w*)\s*(?::[^=\n;]+)?(?<![=!<>])=(?!=)\s*(?P<v>[^\n;]+)"
    r"|\bfor\s+(?:\(\s*)?(?P<loop>[A-Za-z_]\w*)[^{]*?\bin\s+(?P<lv>[^{\n]+)\{"
)
_CALLER = re.compile(r"sourceApplication|SourceApplicationKey|\.\s*annotation\b")


def _links(src: Source) -> Iterator[Hit]:
    for m in _HANDLERS.finditer(src.bare):
        param = next(g for g in m.groupdict().values() if g)
        if m.group("d"):  # .onOpenURL { url in: the block is the handler
            brace = src.bare.rfind("{", m.start(), m.end())
        else:
            brace = src.bare.find("{", m.end())
        end = close_of(src.bare, brace, 100_000) if brace >= 0 else -1
        if end < 0:
            continue
        code = src.bare[brace:end]
        if _CALLER.search(code):
            continue  # the app looks at who sent the link
        yield from _link_body(src, brace, code, param)


def _link_body(src: Source, at: int, code: str, param: str) -> Iterator[Hit]:
    seeds = {param}
    carry: set[str] = set()
    prop = re.compile(rf"\.\s*(?:{_PARTS})\b|\[\s*\w+\s+(?:{_PARTS})\s*\]")
    for _ in range(3):
        for m in _ASSIGN.finditer(code):
            name, value = (
                (m.group("name"), m.group("v"))
                if m.group("name")
                else (m.group("loop"), m.group("lv"))
            )
            mentioned = re.findall(r"[A-Za-z_]\w*", value)
            if any(u in seeds | carry for u in mentioned):
                seeds.add(name)
                if prop.search(value) or any(u in carry for u in mentioned):
                    carry.add(name)
    if not carry:
        return
    names = "|".join(re.escape(n) for n in sorted(carry))
    checked = re.compile(
        rf"(?:{names})\s*\??\.\s*host\s*(?:==|!=)|\[\s*\[?\s*(?:{names})\s*\.?\s*host\s*\]?\s+isEqual"
        r"|(?i:allowed|allowlist|whitelist|trusted)|hasPrefix\s*\(\s*\"https://|hasPrefix\s*:\s*@\"https://"
    )
    if checked.search(code):
        return
    used = re.compile(rf"(?<![\w.])(?:{names})\b")
    for kind, sink in _SINKS:
        for s in sink.finditer(code):
            a, b = src.statement(at + s.start())
            if used.search(src.bare[a:b]):
                what = f"a link opened in the app hands its address parts to {kind} without a check"
                yield LINK, at + s.start(), what, MEDIUM
                return


# --- clipboard, unarchiving, Face ID ----------------------------------------------------------
_PASTE = re.compile(
    r"(?P<recv>UIPasteboard\s*\.\s*general|\[\s*UIPasteboard\s+generalPasteboard\s*\]|\b[a-z]\w*)"
    r"\s*\.\s*(?:string|strings)\s*=(?!=)\s*(?P<v>[^\n;]+)"
    r"|\[\s*\[\s*UIPasteboard\s+generalPasteboard\s*\]\s+setString\s*:(?P<ov>[^\]\n]+)\]"
)
_ANY_PASTE = re.compile(r"\bUIPasteboard\b")
_EXPIRES = re.compile(r"localOnly|expirationDate|LocalOnly|ExpirationDate")
_UNARCHIVE = re.compile(
    r"\bunarchiveObject\s*\(\s*with(?:File)?\s*:|\bunarchiveTopLevelObjectWithData\b"
    r"|\bunarchiveObjectWith(?:Data|File)\s*:|\brequiresSecureCoding\s*=\s*(?:false|NO)\b"
    r"|setRequiresSecureCoding\s*:\s*NO\b"
)
_OUTSIDE = re.compile(
    r"URLSession|dataTask|NSURLConnection|dataWithContentsOfURL|URL\s*\(\s*string\s*:"
    r"|URLWithString|UIPasteboard|generalPasteboard|message\s*\.\s*body|\.\s*userInfo\b"
    r"|queryItems|\bAF\s*\.\s*request|Alamofire|MCSession|didReceive\w*\s*data|GCDAsyncSocket"
)
_DATA_ARG = re.compile(r"\s*[(:]?\s*(?:with(?:File)?\s*:)?\s*([A-Za-z_]\w*)")
_FUNCTION = re.compile(r"\bfunc\s+\w+\s*\(|(?m:^)[ \t]*[-+]\s*\([^)]*\)\s*\w+")
_EVALUATE = re.compile(r"\bevaluatePolicy\s*[(:]")
_KEYCHAIN = re.compile(
    r"(?i)keychain|SecItem|kSecAttrAccessControl|SecAccessControl|kSecUseAuthenticationContext"
)
_UNLOCKS = re.compile(
    r"=\s*(?:true|YES)\b|performSegue|\bpresent\s*\(|presentViewController|pushViewController"
    r"|dismiss\s*\(|dismissViewController|rootViewController\s*="
)
_MEANINGFUL = re.compile(r"(?i)token|credential|password|decrypt|secret|key")


def _clipboard(src: Source) -> Iterator[Hit]:
    if not _ANY_PASTE.search(src.bare):
        return
    boards = set(
        re.findall(r"\b([a-z]\w*)\s*(?::[^=\n]+)?=\s*UIPasteboard\s*\.\s*general\b", src.bare)
    )
    for m in _PASTE.finditer(src.bare):
        recv = m.group("recv") or ""
        if recv and recv[0].islower() and recv not in boards:
            continue
        value = m.group("v") or m.group("ov") or ""
        near = src.window(src.line(m.start()), 3, 3)
        names = secret_names(value)
        if names and not _EXPIRES.search(near):
            what = f"{names[0]} is copied to the clipboard, where other apps can read it"
            yield CLIPBOARD, m.start(), what, INFO


def _network_block_param(src: Source, name: str, at: int) -> bool:
    """Whether a name is a parameter of the block around an offset that a network call hands
    its data to: `dataTask(with: url) { data, _, _ in`, `^(NSData *data, NSURLResponse *r, ...)`."""
    floor = src.lines.span(src.line(at) - 40, src.line(at))[0]
    me = re.escape(name)
    header = re.compile(
        rf"\{{\s*\[?[^\]{{}}]*\]?\s*\(?\s*(?:\w+\s*,\s*)*{me}\b[^{{}}]*?\bin\b"
        rf"|\^\s*\([^)]*\b{me}\s*[,)]"
    )
    last = None
    for m in header.finditer(src.bare, floor, at):
        last = m
    if last is None:
        return False
    brace = last.start() if src.bare[last.start()] == "{" else src.bare.find("{", last.end())
    end = close_of(src.bare, brace, 50_000) if brace >= 0 else -1
    before = src.bare[max(0, last.start() - 300) : last.start()]
    return end > at and bool(_OUTSIDE.search(before))


def _unarchive(src: Source) -> Iterator[Hit]:
    """An unarchiving call whose data visibly came from outside: its value was read from the
    network or the clipboard, or it is the data a network call handed to the block around it.
    `requiresSecureCoding = false` counts when the function also reads from outside."""
    what = (
        "objects that came from outside the app are read back without a list of allowed types "
        "(NSKeyedUnarchiver)"
    )
    for m in _UNARCHIVE.finditer(src.bare):
        if "equiresSecureCoding" in m.group(0):
            a, b = body(src, _FUNCTION, m.start())
            if _OUTSIDE.search(src.bare[a:b]):
                yield UNARCHIVE, m.start(), what, MEDIUM
            continue
        arg = _DATA_ARG.match(src.bare, m.end())
        name = arg.group(1) if arg else ""
        if not name:
            continue
        trail = given(src, name, m.start())
        if _OUTSIDE.search(trail) or _network_block_param(src, name, m.start()):
            yield UNARCHIVE, m.start(), what, MEDIUM


def _biometric(src: Source) -> Iterator[Hit]:
    if _KEYCHAIN.search(src.bare):
        return
    for m in _EVALUATE.finditer(src.bare):
        brace = src.bare.find("{", m.end())
        end = close_of(src.bare, brace, 20_000) if brace >= 0 else -1
        if brace < 0 or end < 0 or src.line(brace) - src.line(m.start()) > 3:
            continue
        reply = src.bare[brace:end]
        if _UNLOCKS.search(reply) and not _MEANINGFUL.search(reply):
            what = (
                "a Face ID or Touch ID answer only opens the app (evaluatePolicy); nothing in "
                "the Keychain needs it"
            )
            yield BIOMETRIC, m.start(), what, INFO


# Each rule with the words a file must hold for the rule to read it (a quick first cut).
RULES: tuple[tuple[Rule, tuple[str, ...]], ...] = (
    (_file_access, ("AccessFromFileURLs", "UIWebView")),
    (_bridges, ("ScriptMessageHandler", "ontentController")),
    (_html, ("loadHTMLString",)),
    (_script, ("evaluateJavaScript", "stringByEvaluatingJavaScript")),
    (_links, ("func application", "func scene", "onOpenURL", "openURL", "handleOpenURL")),
    (_clipboard, ("UIPasteboard",)),
    (_unarchive, ("narchive", "equiresSecureCoding")),
    (_biometric, ("evaluatePolicy",)),
)
