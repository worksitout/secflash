"""How SecFlash's own line rules read Swift, Groovy and PowerShell: the comments and strings of
Groovy and PowerShell (own_text blanks them, keeping what a GString or an expandable string pastes
in; Swift's are in own_text already), and where request data comes in (own_follow): Vapor and
Hummingbird in Swift, Grails in Groovy, Azure Functions, Pode and HttpListener in PowerShell.
A Jenkins pipeline's parameters are not request data here: the rules read them on their own.
Uses: re, .own_script_lang (Words). Used by: worker.jobs.code_patterns.own_text, .own_follow.
"""

import re

from worker.jobs.code_patterns.own_script_lang import Words

_BLOCK = r"/\*.*?\*/"
_SLASHES = r"(?<![:\\/])//[^\n]*"
_SQ = r"'(?:\\.|[^'\\\n])*'"
_DQ = r'"(?:\\.|[^"\\\n])*"'

TOKENS = {
    # Groovy: '...' and '''...''' are plain text; "..." and """...""" are GStrings ($x, ${...}).
    "groovy": re.compile(
        rf"(?P<c>{_BLOCK}|{_SLASHES}|\A#![^\n]*)"
        rf'|(?P<t>"""(?:\\.|[^\\])*?"""|{_DQ})'
        rf"|(?P<s>'''(?:\\.|[^\\])*?'''|{_SQ})",
        re.S,
    ),
    # PowerShell: # and <# #> comments; '...' and @'...'@ are plain text (a quote is written
    # ''), "..." and @"..."@ expand $x and $(...); the backtick escapes.
    "powershell": re.compile(
        r"(?P<c><#.*?#>|#[^\n]*)"
        r"|(?P<t>@\"[ \t]*\n.*?\n[ \t]*\"@|\"(?:`.|\"\"|[^\"`])*\")"
        r"|(?P<s>@'[ \t]*\n.*?\n[ \t]*'@|'(?:''|[^'])*')",
        re.S,
    ),
}
HOLES = {
    "groovy": re.compile(r"\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}|\$[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*"),
    "powershell": re.compile(
        r"\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|\$\{[^}\n]*\}"
        r"|\$(?:env:|script:|global:|using:)?[A-Za-z_]\w*"
    ),
}

_SWIFT_REQ = r"(?:req|request|_req|httpRequest|context|ctx)"
_SWIFT_NUM = r"(?:Int|Int64|Int32|UInt|Double|Float|Bool|UUID)"
_PS_NAME = r"\$(?:env:|script:|global:|using:|local:|private:)?[A-Za-z_]\w*|\$\{[^}\n]+\}"

WORDS = {
    "swift": Words(
        # A read typed as a number or an id (req.parameters.get("id", as: Int.self)) is not.
        request=re.compile(
            rf"(?<![\w.]){_SWIFT_REQ}\s*\.\s*(?:query(?!\s*(?:\[|\.\s*get\s*\()\s*{_SWIFT_NUM}\.self)"
            rf"|parameters(?!\s*\.\s*get\s*\([^()\n]*\bas\s*:\s*{_SWIFT_NUM}\.self)"
            r"|content|headers|cookies"
            r"|body\s*\.\s*(?:string|data)|url\s*\.\s*(?:query|path|string)"
            r"|uri\s*\.\s*(?:queryParameters|query|path))\b"
            rf"|(?<![\w.]){_SWIFT_REQ}\s*\.\s*decode\s*\("
        ),
        numbers=r"Int|Int64|Int32|UInt|Double|Float|Bool|UUID",
        reshapes=re.compile(
            r"String|Substring|URL|URI|[\w.]*\.(?:lowercased|uppercased|trimmingCharacters"
            r"|replacingOccurrences|appending|appendingPathComponent|joined"
            r"|removingPercentEncoding)"
        ),
        callee=re.compile(r"(?<![\w.])(?P<callee>[A-Za-z_]\w*(?:\s*[?!]?\.\s*\w+)*)\s*\("),
        names=re.compile(r"(?<![\w.\\])[A-Za-z_]\w*"),
        assign=r"(?<![\w.]){n}\s*(?::\s*[\w<>?!\[\]., ]+?)?\s*(?P<op>\+)?=(?![=>])\s*",
    ),
    "groovy": Words(
        # Grails: params, the request's parameters, headers, body and address.
        request=re.compile(
            r"(?<![\w.$])params\b(?!\s*\.\s*(?:int|long|double|float|short|byte|boolean)\s*\()"
            r"|(?<![\w.$])request\s*\.\s*(?:getParameter|getParameterValues|getParameterMap"
            r"|parameterMap|getHeader|getHeaders|getCookies|cookies|JSON|XML|reader|getReader"
            r"|inputStream|getInputStream|queryString|getQueryString|requestURI|getRequestURI"
            r"|forwardURI)\b"
        ),
        numbers=r"Integer\.parseInt|Integer\.valueOf|Long\.parseLong|Long\.valueOf|Double\.parseDouble"
        r"|Boolean\.parseBoolean|UUID\.fromString|params\.(?:int|long|double|float|short|byte"
        r"|boolean)",
        reshapes=re.compile(
            r"String|String\.valueOf|URLDecoder\.decode|JsonBuilder|JsonOutput\.toJson"
            r"|[\w.]*\.(?:trim|toLowerCase|toUpperCase"
            r"|replace|replaceAll|join|decodeURL|decodeBase64|decodeHex|toString)"
        ),
        callee=re.compile(
            r"(?<![\w.$])(?:new\s+)?(?P<callee>[A-Za-z_$][\w$]*(?:\s*[?*]?\.\s*[\w$]+)*)\s*\("
        ),
        # A GString's $name pastes the name in: it is read like ${name}.
        names=re.compile(r"(?<![\w.])[A-Za-z_]\w*"),
        assign=r"(?<![\w.$]){n}\s*(?P<op>\+|<<)?=(?![=~])\s*",
    ),
    "powershell": Words(
        # Azure Functions ($Request.Query, .Body), Pode ($WebEvent.Query, .Data) and an
        # HttpListener's request ($context.Request.QueryString).
        request=re.compile(
            r"(?i)\$(?:Request|WebEvent|(?:context|ctx)\s*\.\s*Request)\s*\.\s*(?:Query|QueryString"
            r"|Body|RawBody|Data|Params|Parameters|Headers|Cookies|Form|Url|RawUrl|InputStream"
            r"|Files)\b"
        ),
        numbers=r"(?!)",
        reshapes=re.compile(r"(?!)"),
        callee=re.compile(r"(?<![\w$.-])(?P<callee>\[[\w.]+\]::\w+|[A-Za-z_]\w*)\s*\("),
        names=re.compile(_PS_NAME),
        assign=r"(?i)(?<![\w$:]){n}(?![\w:])\s*(?P<op>\+)?=(?!=)\s*",
    ),
}
# A Jenkins pipeline (a Jenkinsfile, a shared library's vars/ step): its parameters and the
# values a pull request sets come from whoever starts the build, not from a web visitor.
PIPELINE = re.compile(r"(?:^|/)(?:[^/]*Jenkinsfile|[^/]*\.jenkinsfile|vars/[^/]+\.groovy)$")
