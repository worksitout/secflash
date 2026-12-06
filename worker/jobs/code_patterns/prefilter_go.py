"""The prefilter's words for the Go rules (net/http, gin, Echo, Fiber, chi, gorilla/mux,
httprouter, beego): where request data comes from and the dangerous calls of each rule, as
prefilter.py reads them (a need is names, then shapes), and the endings and rule prefix of the
language. Kept apart so prefilter.py stays one screenful per language family.
Uses: nothing. Used by: worker.jobs.code_patterns.prefilter (ENDINGS, PREFIXES, SOURCES, SINKS).
"""

Need = tuple[str, ...]

ENDINGS = {".go": "go"}
PREFIXES = {"go": "go"}

# What a handler reads off a *http.Request (the list in infra/code-patterns/opengrep/go-*).
_GO_REQUEST = (
    "URL|Form|PostForm|MultipartForm|Body|Header|FormValue|PostFormValue|FormFile|Cookie|Cookies"
    "|PathValue|MultipartReader"
)
# A response the handler said is HTML, or text that starts with a tag (net/http then sends it as
# text/html).
_GO_HTML = (
    r"""(?i)text/html|MIMEHTML|\.Type\(\s*"html"|"\s*<(?:!doctype|html|head|script|iframe|h1|div"""
    r"""|font|table|a|style|title|b|body|br|p|!--)[\s>/]"""
)

SOURCES: dict[str, list[Need]] = {
    "go": [
        # net/http: a handler's *http.Request, or the one inside a framework's context.
        (
            "Request",
            rf"\*\s*http\s*\.\s*Request\b|\.\s*Request\s*(?:\(\s*\))?\s*\.\s*(?:{_GO_REQUEST})\b",
        ),
        ("Vars|URLParam|URLParamFromCtx|ParamsFromContext",),
        ("Params", r"\bhttprouter\s*\.\s*Params\b"),
        # gin and Echo handlers, by their context's type (context.Context is in most Go files).
        ("Context", r"\*\s*gin\s*\.\s*Context\b|\becho\s*\.\s*Context\b"),
        ("Ctx", r"\bfiber\s*\.\s*Ctx\b"),
        # beego: a controller's own readers, in a file that names beego.
        (
            "GetString|GetStrings|Input|GetFile|Ctx|ParseForm|BindJSON|BindForm|Bind",
            r"\bbeego\b",
        ),
    ],
}

SINKS: dict[str, list[Need]] = {
    "sf-go-sql": [
        (
            "Query|QueryRow|Exec|Prepare|Queryx|QueryRowx|MustExec|NamedQuery|NamedExec|Preparex"
            "|PrepareNamed|Raw|SQL|QueryContext|QueryRowContext|ExecContext|PrepareContext"
            "|QueryxContext|QueryRowxContext|MustExecContext|NamedQueryContext|NamedExecContext"
            "|PreparexContext",
        ),
        # sqlx's Select and Get scan into the first argument: Select(&out, query).
        (
            "Select|Get|SelectContext|GetContext",
            r"\.\s*(?:Select|Get)(?:Context)?\s*\(\s*(?:\w+\s*,\s*)?&",
        ),
        # A condition given as text put together in the call.
        (
            "Where|Or|Not|Having|Joins|Select|Distinct|And|Expr",
            r"\.\s*(?:Where|Or|Not|Having|Joins|Select|Distinct|And|Expr)\s*\(\s*"
            r"(?:fmt\s*\.\s*Sprintf|strings\s*\.\s*Join|[^,()]*\+)",
        ),
        ("Order|OrderBy|Group|GroupBy|Asc|Desc",),
    ],
    "sf-go-shell": [("Command|CommandContext|Exec|StartProcess",)],
    "sf-go-path": [
        (
            "Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll|Mkdir|MkdirAll|ReadDir"
            "|Truncate|Rename|ServeFile",
            r"\b(?:os|ioutil|http)\s*\.\s*(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove"
            r"|RemoveAll|Mkdir|MkdirAll|ReadDir|Truncate|Rename|ServeFile)\s*\(",
        ),
        (
            "File|FileAttachment|SaveUploadedFile|Attachment|Inline|SendFile|Download|SaveFile"
            "|SaveToFile",
            r"\.\s*(?:File|FileAttachment|SaveUploadedFile|Attachment|Inline|SendFile|Download"
            r"|SaveFile|SaveToFile)\s*\(",
        ),
    ],
    "sf-go-ssrf": [
        (
            "Get|Head|Post|PostForm|NewRequest|NewRequestWithContext",
            r"\bhttp\s*\.\s*(?:Client\b|DefaultClient\b|Get\b|Head\b|Post\b|PostForm\b|NewRequest)",
        ),
        ("R", r"\.\s*R\s*\(\s*\)\s*\.\s*(?:Get|Post|Put|Patch|Delete|Head|Options)\s*\("),
        ("NewSingleHostReverseProxy|Dial|DialTimeout",),
    ],
    "sf-go-redirect": [
        ("Redirect",),
        ("Set|Add", r"""["']Location["']"""),
    ],
    "sf-go-xss": [
        (
            "HTML|JS|HTMLAttr|CSS|URL|Srcset",
            r"\btemplate\s*\.\s*(?:HTML|JS|HTMLAttr|CSS|URL|Srcset)\s*\(",
        ),
        ("Fprintf|Fprint|Fprintln|WriteString|Write|SendString|Send", _GO_HTML),
        ("HTML|HTMLBlob", r"\becho\b"),
        ("Data", r"(?i)text/html|MIMEHTML"),
    ],
    "sf-go-template": [("Parse", r"\btemplate\b")],
}
