"""How SecFlash's own line rules read Perl and shell scripts: their comments and strings (own_text
blanks them: Perl's POD, here-documents, q/qq/qw/qx and regex literals, shell's # comments, single
and double quotes and here-documents, with the variables a string expands kept), and where request
data comes in (own_follow): a CGI script's environment, CGI.pm, Mojolicious, Dancer2, Catalyst
and Plack in Perl, the CGI variables in a shell script. Text is only read, never run.
Uses: re. Used by: worker.jobs.code_patterns.own_text, .own_follow.
"""

import re
from dataclasses import dataclass

# --- strings and comments ---------------------------------------------------------------------

_NOT_AN_OPERATOR = r"(?<![\w$@%&*>:\-])"  # q, s, m... as a word of their own, not $s or ->m


def _delimited(tag: str, parts: int = 1) -> str:
    """A quote-like body: a pair of brackets (nested once) or the same character at both ends;
    with parts=2 the second half of s/// and tr/// too."""
    pairs = [
        r"\{(?:\\.|[^{}\\]|\{(?:\\.|[^{}\\])*\})*\}",
        r"\((?:\\.|[^()\\]|\((?:\\.|[^()\\])*\))*\)",
        r"\[(?:\\.|[^\[\]\\])*\]",
        r"<(?:\\.|[^<>\\])*>",
    ]
    bracket = "(?:" + "|".join(pairs) + ")"
    body = rf"(?:\\.|(?!(?P={tag})).)*(?P={tag})"
    same = rf"(?P<{tag}>[^\w\s{{(\[<=,;)}}>#]){body}"
    if parts == 2:
        return rf"(?:{bracket}\s*{bracket}|{same}{body})"
    return rf"(?:{bracket}|{same})"


def _heredoc(tag: str, quote: str) -> str:
    return rf"<<~?{quote}(?P<{tag}>[A-Za-z_]\w*){quote}[^\n]*\n.*?^[ \t]*(?P={tag})[ \t]*$"


_PL_EXPANDS = "|".join(
    [
        r"\"(?:\\.|[^\"\\])*\"",
        r"`(?:\\.|[^`\\])*`",
        _NOT_AN_OPERATOR + "q[qx]" + _delimited("d1"),
        _heredoc("h1", '"'),
        _heredoc("h2", ""),
    ]
)
_PL_KEEPS = "|".join(
    [
        r"'(?:\\.|[^'\\])*'",
        _heredoc("h3", "'"),
        _NOT_AN_OPERATOR + "(?:qw|qr|q|m)" + _delimited("d2") + "[a-z]*",
        _NOT_AN_OPERATOR + "(?:s|tr|y)" + _delimited("d3", 2) + "[a-z]*",
        r"(?:(?<=[=!]~)|(?<=[=!]~\s)|(?<=\()|(?<=split\s))/(?:\\.|[^/\\\n])*/[a-z]*",
    ]
)
TOKENS = {
    # Perl: POD and what follows __END__ are comments; "...", `...`, qq and qx and a here-document
    # with a bare or double-quoted tag expand variables; '...', q, qw, regexes and s/// do not.
    "perl": re.compile(
        r"(?P<c>^=[a-zA-Z]\w*\b.*?(?:^=cut\b[^\n]*|\Z)|^__(?:END|DATA)__\b.*\Z|(?<![$\\])#[^\n]*)"
        rf"|(?P<t>{_PL_EXPANDS})|(?P<s>{_PL_KEEPS})",
        re.S | re.M,
    ),
    # Shell: a # starts a comment only at the start of a word; '...' and $'...' and a here-document
    # with a quoted tag keep their text as it is, "..." and a bare-tag here-document expand.
    "shell": re.compile(
        r"(?P<c>(?:^|(?<=[\s;|&()]))#[^\n]*)"
        r"|(?P<t>\"(?:\\.|[^\"\\])*\"|<<-?[ \t]*(?P<h1>[A-Za-z_]\w*)[^\n]*\n.*?^\t*(?P=h1)[ \t]*$)"
        r"|(?P<s>\$'(?:\\.|[^'\\])*'|'[^']*'"
        r"|<<-?[ \t]*(?P<q>['\"])(?P<h2>\w+)(?P=q)[^\n]*\n.*?^\t*(?P=h2)[ \t]*$)",
        re.S | re.M,
    ),
}
# What an expanding string runs as code: Perl's $name, ${...}, $x->{k}[0], @{[ ... ]}; the shell's
# $name, ${...}, $1, $@, $(...) and `...`.
HOLES = {
    "perl": re.compile(
        r"\$\{[^{}\n]*\}|\$(?:::)?\w+(?:::\w+)*(?:(?:->)?(?:\[[^\]\n]*\]|\{[^}\n]*\}))*"
        r"|@\{\[[^\]]*\]\}|@\w+(?:\[[^\]\n]*\])?"
    ),
    "shell": re.compile(
        r"\$\{[^{}\n]*\}|\$[A-Za-z_]\w*|\$[@*#?$!0-9]|\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`"
    ),
}

# Tests, examples and someone else's code copied in: the C, Perl and shell rules leave them alone.
_LEFT_ALONE = re.compile(
    r"(?:^|/)(?:tests?|t|spec|specs|examples?|samples?|fuzz|fuzzing|benchmarks?|vendor|vendors"
    r"|unit[-_]?tests?|fuzz[-_]?tests?|fuzzers?|test[-_]?suites?|testdata"
    r"|third[-_]?party|deps|external|extern|node_modules|bower_components)/|(?:^|/)local/lib/perl5/"
    r"|(?:^|/)[^/]*(?:_test|_tests|\.test|_spec|_unittest)\.\w+$|\.(?:t|bats)$"
)


def left_alone(rel: str) -> bool:
    return bool(_LEFT_ALONE.search(rel.replace("\\", "/").lower()))


# --- where request data comes from ------------------------------------------------------------

_CGI_NAMES = r"QUERY_STRING|REQUEST_URI|PATH_INFO|PATH_TRANSLATED|CONTENT_TYPE|HTTP_[A-Z0-9_]+"


@dataclass(frozen=True)
class Words:
    request: re.Pattern[str]  # a read of request data
    numbers: str  # calls whose result is a number or a yes/no ("a|b")
    reshapes: re.Pattern[str]  # calls whose result is still the value they were given
    callee: re.Pattern[str]  # a call, with its name as the group "callee"
    names: re.Pattern[str]  # a variable read in an expression
    assign: str  # an assignment to {n} (the escaped name); the value starts at the match's end


WORDS = {
    "perl": Words(
        request=re.compile(
            r"\$(?:q|cgi|query|cgi_query|form|req|request|r)\s*->\s*(?:param|url_param|multi_param"
            r"|Vars|cookie|query_string|path_info|request_uri|raw_body|content|body|header|headers"
            r"|parameters|query_parameters|body_parameters|uri|url)\b"
            r"|\$(?:c|self|ctx|context)\s*->\s*(?:param|every_param|req|request|cookie"
            r"|signed_cookie)\b"
            r"|(?<![\w$>:])(?:param|url_param|multi_param|query_parameters|body_parameters"
            r"|route_parameters)\s*(?:\(|->)"
            r"|(?<![\w$>:])params\s*->"
            r"|(?<![\w$>:])request\s*->\s*(?:body|header|headers|param|params|uri|path"
            r"|query_string|content)\b"
            r"|\$ENV\s*\{"
        ),
        numbers=r"int|length|scalar|defined|exists|abs|hex|oct|looks_like_number|ref",
        reshapes=re.compile(
            r"join|lc|uc|lcfirst|ucfirst|sprintf|substr|reverse|split|trim|uri_unescape"
            r"|URI::Escape::uri_unescape|decode_utf8|Encode::decode_utf8|decode|encode_utf8"
            r"|Encode::decode|Encode::encode|catfile|catdir|File::Spec->catfile|File::Spec->catdir"
            r"|url_decode|unescape|CGI::unescape"
        ),
        callee=re.compile(
            r"(?<![\w$>:@%&])(?P<callee>\$?[A-Za-z_]\w*(?:::\w+)*(?:\s*->\s*\w+)*)\s*\("
        ),
        names=re.compile(r"[$@]\w+|\$\{\w+\}"),
        assign=(
            r"(?:(?<![\w$@%]){n}(?![\w\[{{])\s*(?P<op>\.)?=(?![=~>])\s*"
            r"|\b(?:my|our|local|state)\s*\(\s*(?:[$@%]\w+\s*,\s*)*{n}(?!\w)[^)]*\)\s*=(?![=~>])\s*)"
        ),
    ),
    "shell": Words(
        request=re.compile(rf"\$\{{?(?:{_CGI_NAMES})\b"),
        numbers=r"(?!)",
        reshapes=re.compile(r"(?!)"),
        callee=re.compile(r"(?!)(?P<callee>x)"),
        names=re.compile(r"(?:(?<=\$)|(?<=\$\{))[A-Za-z_]\w*"),
        assign=(
            r"(?m)(?:(?:^|[;&|({{])[ \t]*(?:(?:local|export|readonly|declare|typeset)"
            r"(?:[ \t]+-\w+)*[ \t]+)?{n}(?P<op>\+)?="
            r"|(?:^|[;&|({{\s])for[ \t]+{n}[ \t]+in\b)"
        ),
    ),
}
# A Perl read of the environment counts only for the CGI variables the visitor's request fills
# (the name may be quoted, so it is read from the text with strings).
CONFIRM = (
    (
        re.compile(r"\$ENV\b"),
        re.compile(rf"\$ENV\s*\{{\s*['\"]?(?:{_CGI_NAMES})\b"),
    ),
)
