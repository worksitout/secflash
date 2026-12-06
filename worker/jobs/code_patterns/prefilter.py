"""Which files Opengrep needs to read at all, and in which runs. A rule reports at the dangerous
call, and Opengrep 2 follows request data to it from other files, so per language a file is
handed over when it names one of a rule's dangerous calls or a place request data comes from,
if that language has both; every run with a language's dangerous calls also gets its request
files (cross_runs). The lists mirror infra/code-patterns/opengrep;
tests/test_opengrep_prefilter.py fails when they drift.
Uses: .prefilter_dart_scala_lua, .prefilter_swift, .prefilter_vb_clj_apex, .prefilter_cr_r,
.prefilter_go, .prefilter_jvm.
Used by: worker.jobs.code_patterns.opengrep_run (run_opengrep).
"""

import re
from dataclasses import dataclass, field
from pathlib import Path

from worker.jobs.code_patterns import prefilter_cr_r as crr
from worker.jobs.code_patterns import prefilter_dart_scala_lua as dsl
from worker.jobs.code_patterns import prefilter_go as gop
from worker.jobs.code_patterns import prefilter_jvm as jvm
from worker.jobs.code_patterns import prefilter_swift as sw
from worker.jobs.code_patterns import prefilter_vb_clj_apex as vca

# A need: (names, shapes...). One of the names ("a|b") must be in the file as a whole identifier:
# they are the fixed words of the rule's own patterns, and the test checks every pattern against
# them. Where such a name is in nearly every file (get, send, request), the shapes say what the
# pattern has around it, as regexes that must all be found too: the call's bracket, the object
# a metavariable-regex allows in front, the "html" a pattern wants in a string. A need with
# no names ("") is its shapes alone: a sink that is punctuation, like backticks or PHP's <?= tag.
Need = tuple[str, ...]

_NAME = re.compile(r"[A-Za-z_$][\w$]*")
# The language of a file's rules, by its ending; anything else is JS/TS.
ENDINGS = {
    ".py": "python",
    ".rb": "ruby",
    ".rake": "ruby",
    ".php": "php",
    ".ex": "elixir",
    ".exs": "elixir",
    ".cs": "csharp",
    ".rs": "rust",
    # Dart, Scala and Lua (their words are in prefilter_dart_scala_lua.py).
    ".dart": "dart",
    ".scala": "scala",
    ".sc": "scala",
    ".lua": "lua",
    **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".hh", ".hxx", ".ino"), "c"),
    # VB.NET, Clojure and Apex (their words are in prefilter_vb_clj_apex.py).
    ".vb": "vb",
    ".clj": "clojure",
    ".cljc": "clojure",
    ".cls": "apex",
    # Swift servers (their words are in prefilter_swift.py).
    ".swift": "swift",
    # Crystal and R (their words are in prefilter_cr_r.py).
    ".cr": "crystal",
    ".R": "r",
    ".r": "r",
    # Go (its words are in prefilter_go.py).
    **gop.ENDINGS,
    # Java and Kotlin servers (their words are in prefilter_jvm.py).
    ".java": "java",
    ".kt": "kotlin",
}
# The part of a rule's id that names its language: sf-<prefix>-<flow>.
PREFIXES = {
    "js": "js",
    "python": "py",
    "ruby": "rb",
    "php": "php",
    "elixir": "ex",
    "csharp": "cs",
    "rust": "rs",
    "dart": "dart",
    "scala": "scala",
    "lua": "lua",
    "c": "c",
    "vb": "vb",
    "clojure": "clj",
    "apex": "apex",
    "swift": "swift",
    "crystal": "cr",
    "r": "r",
    **gop.PREFIXES,
    "java": "java",
    "kotlin": "kt",
}
_DOT = r"\s*[?!]?\.\s*"  # a.b, a?.b, a!.b
_OPEN = r"\s*[(<]"  # name( or name<T>(


def _call(names: str) -> str:
    """One of the names, called."""
    return rf"(?<![\w$])(?:{'|'.join(map(re.escape, names.split('|')))}){_OPEN}"


def _on(objects: str, names: str) -> str:
    """One of the names, called on one of the objects."""
    return rf"(?<![\w$.])(?:{objects}){_DOT}(?:{names}){_OPEN}"


_JS_SQL = "query|execute|raw|whereRaw|orderByRaw|havingRaw|$queryRawUnsafe|$executeRawUnsafe"
_JS_HTTP = "fetch|axios|got|needle|request"
_VERBS = "get|post|put|patch|delete|head"
_PY_VERBS = "route|get|post|put|patch|delete|api_route"
# What the C# rules read off a request object (the list in infra/code-patterns/opengrep/cs-*).
_CS_REQUEST = (
    "Query|Form|Headers|Cookies|Body|BodyReader|RouteValues|QueryString|Params|InputStream"
    "|RawUrl|Url|UrlReferrer|UserAgent|Files|ServerVariables|Unvalidated|PathInfo"
    "|ReadFormAsync|ReadFromJsonAsync|BinaryRead"
)
# What the Rust rules take as request data (the list in infra/code-patterns/opengrep/rs-*).
_RS_TYPED = "Query|Path|Json|Form|RawForm"  # with the type they read into: Query<Search>
_RS_WHOLE = "RawQuery|Multipart|HeaderMap|CookieJar"
_RS_ROUTES = "get|post|put|delete|patch|head|options"
_RS_REQ = "req|request|_req|http_req|http_request"
_RS_REQUEST = "query_string|match_info|headers|cookie|cookies|uri"
# What the C and C++ rules take as request data (the list in infra/code-patterns/opengrep/c-*).
_C_CGI = r'"(?:QUERY_STRING|REQUEST_URI|PATH_INFO|PATH_TRANSLATED|CONTENT_TYPE|HTTP_[A-Z0-9_]+)"'
_C_REQUEST = "get_param_value|get_header_value|get_file_value|url_params"
_C_DROGON = "getParameter|getOptionalParameter|getBody|getHeader|getCookie|getPath|getQuery"
SOURCES: dict[str, list[Need]] = {
    "js": [
        ("req|_req|request|_request",),
        ("formData|form|searchParams|params",),
        # ({ query }: Request, res) => ...
        (
            "query|body|params|headers|cookies",
            r"\}\s*:\s*(?:express\s*\.\s*)?(?:Request|NextRequest|FastifyRequest)",
        ),
        ("Query|Body|Param|Headers", r"@\s*(?:Query|Body|Param|Headers)\s*\("),  # NestJS
    ],
    "python": [
        ("request|req",),
        (_PY_VERBS, rf"@\s*[\w.]+\.\s*(?:{_PY_VERBS})\s*\("),  # a route function's parameters
        # Tornado: a handler reads the request through its own methods, never naming it.
        (
            "get_argument|get_arguments|get_query_argument|get_query_arguments"
            "|get_body_argument|get_body_arguments",
        ),
    ],
    "ruby": [("params|cookies|request",)],
    # $ is part of a PHP name, so both spellings are listed: $request in a file, request in a rule.
    "php": [
        (
            "$_GET|$_POST|$_REQUEST|$_COOKIE|$_FILES|$_SERVER|$request|$req|request|req|Request"
            "|Input|file_get_contents",
        )
    ],
    "elixir": [("conn|handle_event|handle_in|handle_params|get_req_header|read_body",)],
    "csharp": [
        ("Request|RouteData",),
        # A request handed to a minimal API's handler or kept in a variable: request.Query...
        ("request|req|httpRequest", rf"\b(?:request|req|httpRequest){_DOT}(?:{_CS_REQUEST})\b"),
        # A controller's actions, by the class they extend or by its name.
        ("Controller|ControllerBase",),
        ("", r"\bclass\s+\w+Controller\b"),
        ("FromQuery|FromBody|FromRoute|FromForm|FromHeader|BindProperty",),
        # Razor Pages handlers (OnPostDeleteAsync...) and minimal API routes.
        ("OnGet|OnPost|OnPut|OnDelete|OnPatch",),
        ("", r"\bOn(?:Get|Post|Put|Delete|Patch)\w*\s*\("),
        ("MapGet|MapPost|MapPut|MapDelete|MapPatch",),
    ],
    "rust": [
        # A handler's parameter by its extractor type: q: Query<T>, Path(id): Path<String>.
        (_RS_TYPED, rf":\s*(?:\w+\s*::\s*)*(?:{_RS_TYPED})\s*<"),
        (_RS_WHOLE, rf":\s*&?\s*(?:\w+\s*::\s*)*(?:{_RS_WHOLE})\b"),
        # Rocket: the parameters of a route function.
        (_RS_ROUTES, rf"#\s*\[\s*(?:{_RS_ROUTES})\s*\("),
        # The request object, by its usual names: req.query_string(), req.match_info().
        (_RS_REQUEST, rf"\b(?:{_RS_REQ}){_DOT}(?:{_RS_REQUEST})\s*\("),
    ],
    "c": [
        # A CGI program's environment, read directly or through FastCGI.
        ("getenv|secure_getenv|FCGX_GetParam", _C_CGI),
        ("MHD_lookup_connection_value|mg_http_get_var|mg_get_http_var|getParam",),
        (_C_REQUEST,),
        ("body|path", r"\b(?:req|request|r)\s*\.\s*(?:body|path)\b"),
        (_C_DROGON, rf"->\s*(?:{_C_DROGON})\s*\("),
        ("arg", r"\b(?:server|webServer|httpServer|web)\s*\.\s*arg\s*\("),
        # What a server reads from a socket itself.
        ("recv|recvfrom|SSL_read",),
    ],
    **dsl.SOURCES,
    **vca.SOURCES,
    **sw.SOURCES,
    **crr.SOURCES,
    **gop.SOURCES,
    **jvm.SOURCES,
}
_CS_ADO = (
    "SqlCommand|NpgsqlCommand|MySqlCommand|SqliteCommand|SQLiteCommand|OracleCommand"
    "|OleDbCommand|OdbcCommand|SqlDataAdapter|NpgsqlDataAdapter|MySqlDataAdapter"
    "|SQLiteDataAdapter|OleDbDataAdapter|OdbcDataAdapter|CommandText"
)
_CS_EF = (
    "FromSqlRaw|SqlQueryRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|FromSql|SqlQuery"
    "|ExecuteSqlCommand|ExecuteSqlCommandAsync|ExecuteStoreCommand|ExecuteStoreCommandAsync"
    "|ExecuteStoreQuery|CreateQuery|ObjectQuery"
)
_CS_DAPPER = (
    "Query|QueryAsync|QueryFirst|QueryFirstAsync|QueryFirstOrDefault|QueryFirstOrDefaultAsync"
    "|QuerySingle|QuerySingleAsync|QuerySingleOrDefault|QuerySingleOrDefaultAsync"
    "|QueryMultiple|QueryMultipleAsync|Execute|ExecuteAsync|ExecuteScalar|ExecuteScalarAsync"
    "|ExecuteReader|ExecuteReaderAsync"
)
_CS_HTTP = (
    "GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|GetFromJsonAsync|PostAsync"
    "|PostAsJsonAsync|PutAsync|PutAsJsonAsync|PatchAsync|DeleteAsync|DownloadString"
    "|DownloadStringTaskAsync|DownloadData|DownloadDataTaskAsync|DownloadFile"
    "|DownloadFileTaskAsync|OpenRead|OpenReadTaskAsync|UploadString|UploadData|UploadValues"
)
_RS_SQL_CALLS = (
    "execute|execute_batch|batch_execute|query|query_one|query_opt|query_row|query_drop"
    "|query_first|query_iter|prepare|prepare_cached|simple_query|fetch_all|fetch_one"
    "|fetch_optional"
)
_RS_DB = "conn|connection|db|database|pool|tx|txn|transaction|executor|client"
SINKS: dict[str, list[Need]] = {
    "sf-js-sql": [
        (_JS_SQL, _call(_JS_SQL)),
        ("literal", r"\bSequelize\b"),
        (
            "run|all|get|each|exec|prepare",
            "(?i)"
            + _on(
                r"(?:this\s*\.\s*)?(?:db|database|sqlite|conn|connection)",
                "run|all|get|each|exec|prepare",
            ),
        ),
    ],
    "sf-js-shell": [
        ("exec|execSync|execaCommand|execaCommandSync|spawn|spawnSync|execFile|execFileSync",)
    ],
    "sf-js-ssrf": [
        (_JS_HTTP, _call(_JS_HTTP)),
        (
            f"{_VERBS}|request",
            _on("axios|got|http|https|needle|request|superagent|ky|undici", f"{_VERBS}|request"),
        ),
    ],
    "sf-js-path": [
        (
            "readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream"
            "|unlink|unlinkSync|fs|fsp|fsPromises",
        ),
        ("sendFile|download", _on("res|response", "sendFile|download")),
    ],
    "sf-js-xss": [
        ("send|write|end", _on("res|response", "send|write|end|status")),
        ("send|Response|NextResponse", "(?i)html"),  # an answer whose type is set to HTML
        ("dangerouslySetInnerHTML",),
    ],
    "sf-js-deserialize": [("unserialize|cryo|funcster|yaml|jsyaml",)],
    "sf-py-sql": [("execute|executemany|executescript|raw|text|RawSQL",)],
    "sf-py-shell": [("os|subprocess|asyncio",)],
    "sf-py-ssrf": [
        ("urlopen",),
        ("request", r"\b(?:requests|httpx)\b"),
        (_VERBS, r"\b(?:requests|httpx|client|http_client|http|session|http_session)\b"),
    ],
    "sf-py-path": [
        (
            "open|send_file|FileResponse|os|shutil|read_text|read_bytes|write_text|write_bytes"
            "|unlink",
        )
    ],
    "sf-py-xss": [
        (
            "make_response|Response|HttpResponse|HTMLResponse|render_template_string|mark_safe"
            "|Markup",
        ),
        ("return", r"\broute\b"),  # Flask sends a returned string as HTML
    ],
    "sf-py-deserialize": [("pickle|cPickle|_pickle|dill|marshal|jsonpickle|yaml",)],
    "sf-rb-sql": [
        (
            "where|find_by_sql|order|reorder|group|having|joins|pluck|update_all|Arel|execute"
            "|exec_query|exec_update|exec_delete|select_all|select_one|select_value|select_values"
            "|select_rows|run|fetch",
        )
    ],
    "sf-rb-shell": [("system|exec|spawn|popen|Open3",), ("", r"`|%x")],
    "sf-rb-code": [
        (
            "eval|instance_eval|class_eval|module_eval|send|public_send|__send__|constantize"
            "|safe_constantize|const_get|ERB|inline",
        )
    ],
    "sf-rb-deserialize": [("Marshal|YAML|Psych|Oj",)],
    "sf-rb-redirect": [("redirect_to|redirect",)],
    "sf-rb-path": [("File|IO|FileUtils|send_file|render",)],
    "sf-rb-xss": [("html_safe|raw|render",)],
    "sf-rb-ssrf": [("Net|URI|open|Faraday|HTTParty|RestClient|HTTP|Typhoeus|Excon",)],
    "sf-rb-massassign": [("permit",)],
    "sf-php-sql": [
        (
            "mysqli_query|mysqli_multi_query|mysqli_real_query|mysqli_prepare|pg_query|mysql_query"
            "|query|exec|prepare|multi_query|real_query|executeQuery|executeStatement"
            "|fetchAllAssociative|fetchAssociative|fetchOne|createQuery|createNativeQuery"
            "|get_results|get_row|get_var|get_col|DB|whereRaw|orWhereRaw|selectRaw|havingRaw"
            "|orHavingRaw|orderByRaw|groupByRaw|fromRaw",
        )
    ],
    "sf-php-shell": [
        ("exec|system|shell_exec|passthru|popen|proc_open|pcntl_exec|Process",),
        ("", "`"),
    ],
    "sf-php-code": [
        ("eval|assert|create_function|call_user_func|call_user_func_array|preg_replace",)
    ],
    "sf-php-deserialize": [("unserialize|maybe_unserialize",)],
    "sf-php-include": [("include|include_once|require|require_once",)],
    "sf-php-path": [
        (
            "file_get_contents|fopen|file|readfile|file_put_contents|unlink|copy|rename|mkdir"
            "|rmdir|scandir|opendir|move_uploaded_file|Storage|File|download|response"
            "|SplFileObject",
        )
    ],
    "sf-php-xss": [("echo|print|printf",), ("", r"<\?=")],
    "sf-php-redirect": [("header|redirect|Redirect|RedirectResponse|wp_redirect",)],
    "sf-php-ssrf": [
        (
            f"curl_setopt|curl_setopt_array|curl_init|Http|{_VERBS}|request|get_headers|fsockopen"
            "|wp_remote_get|wp_remote_post|wp_remote_request",
        )
    ],
    "sf-php-extract": [("extract|parse_str",)],
    "sf-ex-sql": [("query|query_many|stream",)],
    "sf-ex-shell": [("System|os|Port",)],
    "sf-ex-code": [("Code|EEx",)],
    "sf-ex-deserialize": [("binary_to_term",)],
    "sf-ex-atom": [("to_atom|binary_to_atom|list_to_atom",)],
    "sf-ex-xss": [("html|raw|safe",)],
    "sf-ex-redirect": [("redirect",)],
    "sf-ex-path": [("File|send_file|send_download",)],
    "sf-ex-ssrf": [("HTTPoison|Req|Tesla|Finch|httpc|hackney",)],
    "sf-cs-sql": [
        (f"{_CS_ADO}|{_CS_EF}",),
        # Dapper's names are everyday words: only called on a connection, as the rule wants.
        (_CS_DAPPER, "(?i)" + _on(r"[\w.]*(?:connection|conn|db|database)", _CS_DAPPER)),
    ],
    "sf-cs-shell": [
        ("Process|ProcessStartInfo",),
        ("Arguments|FileName", r"\bProcess"),  # set on a start info: only where one is used
    ],
    "sf-cs-path": [
        ("File|Directory", r"\b(?:File\s*[.(]|Directory\s*\.)"),
        (
            "FileStream|FileInfo|DirectoryInfo|StreamReader|StreamWriter|PhysicalFile|WriteFile"
            "|TransmitFile|SendFileAsync|SaveAs",
        ),
        ("Results|TypedResults", r"\b(?:Results\s*\.\s*File|TypedResults\s*\.\s*PhysicalFile)\b"),
    ],
    "sf-cs-ssrf": [
        (_CS_HTTP, rf"(?i)(?:client|http)\w*\s*(?:\(\s*\))?{_DOT}(?:{_CS_HTTP}){_OPEN}"),
        ("HttpRequestMessage|WebRequest|HttpWebRequest|BaseAddress",),
    ],
    "sf-cs-redirect": [
        (
            "Redirect|RedirectPermanent|RedirectPreserveMethod|RedirectPermanentPreserveMethod"
            "|RedirectResult",
        ),
        ("Location", r"""\[\s*"Location"\s*\]\s*="""),
    ],
    "sf-cs-deserialize": [
        ("XmlSerializer|DataContractSerializer|DataContractJsonSerializer|DeserializeObject",),
        (
            "Deserialize|UnsafeDeserialize",
            r"(?i)formatter|NetDataContractSerializer|\bbf\b|JsonSerializer\s*\.\s*Deserialize\s*\(",
        ),
    ],
    "sf-cs-xss": [
        ("HtmlString|MvcHtmlString|MarkupString|AppendHtml|SetHtmlContent|InnerHtml",),
        ("Write|WriteAsync", rf"\b(?:Response|response|res){_DOT}Write(?:Async)?\s*\("),
        ("Raw", rf"\bHtml{_DOT}Raw\s*\("),
        ("Content", r"(?i)\bContent\s*\([^;]*html"),
        # Web Forms code-behind: label.Text = ... in an event handler or a page's class.
        ("Text", r"\.\s*Text\s*=[^=]", r"\b(?:EventArgs|Page|UserControl|MasterPage)\b"),
    ],
    "sf-cs-code": [
        ("CSharpScript|Activator|InvokeMember|GetMethod|RunCompile|CompileRenderStringAsync",),
        ("Assembly", rf"\bAssembly{_DOT}Load(?:From|File)?\s*\("),
        ("Razor", rf"\bRazor{_DOT}(?:Parse|Compile|RunCompile)\s*\("),
    ],
    "sf-rs-sql": [
        ("sqlx|diesel|sql_query|raw_sql|query_as|query_scalar",),
        # Database calls are everyday names: only on a connection, pool or client.
        (_RS_SQL_CALLS, "(?i)" + _on(rf"[\w.]*(?:{_RS_DB})", _RS_SQL_CALLS)),
        ("push", "(?i)" + _on(r"(?:qb|builder|\w*query_?builder|\w*_qb)", "push")),
    ],
    "sf-rs-shell": [("Command",), ("arg|args", r"\bCommand\b")],
    "sf-rs-path": [
        ("fs|File|NamedFile|ServeFile",),
        ("open", r"\bOpenOptions\b"),
    ],
    "sf-rs-ssrf": [
        ("reqwest|ureq",),
        (f"{_VERBS}|request", r"(?i)client", rf"{_DOT}(?:{_VERBS}|request)\s*\("),
        ("uri", r"Request\s*::\s*builder\s*\("),
    ],
    "sf-rs-redirect": [("Redirect|redirect|LOCATION|Location|location",)],
    "sf-rs-xss": [
        ("Html|RawHtml|html",),
        ("CONTENT_TYPE|content_type|insert_header", "(?i)html"),
    ],
    "sf-c-sql": [
        (
            "sqlite3_exec|sqlite3_prepare|sqlite3_prepare_v2|sqlite3_prepare_v3|sqlite3_get_table"
            "|mysql_query|mysql_real_query|mysql_send_query|PQexec|PQsendQuery|PQexecParams"
            "|PQprepare|execSqlSync|execSqlAsync|execSqlCoro",
        ),
        ("exec", r"\.\s*exec\s*\("),
    ],
    "sf-c-shell": [("system|popen|_popen|_wsystem|_wpopen|SYSTEM|POPEN|execl|execlp",)],
    "sf-c-path": [
        (
            "fopen|freopen|open|openat|creat|unlink|remove|rename|opendir|ifstream|ofstream"
            "|fstream|_wfopen|_wopen|CreateFileA|CreateFileW|CreateFile|FOPEN|OPEN",
        )
    ],
    "sf-c-format": [
        (
            "printf|wprintf|fprintf|fwprintf|sprintf|dprintf|syslog|snprintf|_snprintf"
            "|_snwprintf|swprintf|SNPRINTF|vprintf|vwprintf|vfprintf|vfwprintf|vsprintf|vsyslog"
            "|vsnprintf|_vsnprintf|_vsnwprintf|vswprintf",
        )
    ],
    "sf-c-ssrf": [("curl_easy_setopt|cpr|Client|SSLClient",)],
    **dsl.SINKS,
    **vca.SINKS,
    **sw.SINKS,
    **crr.SINKS,
    **gop.SINKS,
    **jvm.SINKS,
}
# A rule whose every sink is ruled out by how the file starts. The SSRF rule's sinks all carry
# `pattern-not-inside: "use client"; ...`: a file that opens with that line runs in the browser.
_USE_CLIENT = r"""\A\ufeff?\s*(?:(?://[^\n]*\n|/\*.*?\*/)\s*)*["']use client["']"""
NEVER: dict[str, str] = {"sf-js-ssrf": _USE_CLIENT}

Compiled = tuple[frozenset[str], tuple[re.Pattern[str], ...]]


def names(text: str, lang: str = "") -> set[str]:
    """Every identifier in a text ($ is part of a JS name; in R it reads a part: input$name)."""
    return set(_NAME.findall(text.replace("$", " ") if lang == "r" else text))


def _compile(need: Need) -> Compiled:
    wanted = frozenset(need[0].split("|")) if need[0] else frozenset()
    return wanted, tuple(re.compile(s, re.S) for s in need[1:])


_SOURCES = {lang: [_compile(n) for n in needs] for lang, needs in SOURCES.items()}
_RULES = {
    lang: [
        ([_compile(n) for n in needs], re.compile(NEVER[rule], re.S) if rule in NEVER else None)
        for rule, needs in SINKS.items()
        if rule.startswith(f"sf-{prefix}-")
    ]
    for lang, prefix in PREFIXES.items()
}


def _met(needs: list[Compiled], text: str, found: set[str]) -> bool:
    return any(
        (not wanted or not found.isdisjoint(wanted)) and all(shape.search(text) for shape in shapes)
        for wanted, shapes in needs
    )


def has_source(text: str, lang: str) -> bool:
    """Whether a file with this text names a place request data comes from."""
    return _met(_SOURCES[lang], text, names(text, lang))


def may_sink(text: str, lang: str) -> bool:
    """Whether a file with this text names a dangerous call of any rule of this language."""
    found = names(text, lang)
    return any(
        _met(needs, text, found) and not (never and never.search(text))
        for needs, never in _RULES[lang]
    )


def may_match(text: str, lang: str) -> bool:
    """Whether any rule of this language could fire on this file read alone."""
    return has_source(text, lang) and may_sink(text, lang)


def language_of(rel: str) -> str:
    """Which language's rules a file gets, by its ending."""
    return next((lang for end, lang in ENDINGS.items() if rel.endswith(end)), "js")


@dataclass
class Picked:
    """The source files given, sorted for Opengrep. `alone`: the ones a rule could report in read
    one at a time (request data and a dangerous call in the file itself). `cross`: the ones to
    hand over when it follows data across files, in the order given, which are, per language
    with both, the files with a dangerous call (`sinks`) and the files that take request data
    (`sources`, a file with both is one of these). Each list also holds the files we could not
    judge (`unjudged`)."""

    alone: list[str] = field(default_factory=list)
    cross: list[str] = field(default_factory=list)
    sources: dict[str, list[str]] = field(default_factory=dict)
    sinks: dict[str, list[str]] = field(default_factory=dict)
    unjudged: list[str] = field(default_factory=list)


def pick(root: Path, files: list[str]) -> Picked:
    """Read each file once and sort it (see Picked). The request's file is handed over too, not
    only the dangerous call's: seen on the server with 2.0.0 (2026-11-19), a run whose targets
    held other C# files but not the controller found nothing across files, while the same run
    with the controller among its targets did. One we can't read as UTF-8 text is handed over
    as well: Opengrep decides what to make of it, and reports it."""
    judged: list[tuple[str, str, bool, bool]] = []  # file, language ("" not judged), source, sink
    for rel in files:
        try:
            text = (root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            judged.append((rel, "", False, False))
            continue
        if "\x00" in text:
            judged.append((rel, "", False, False))
            continue
        lang = language_of(rel)
        judged.append((rel, lang, has_source(text, lang), may_sink(text, lang)))
    sourced = {lang for _, lang, source, _ in judged if source}
    both = sourced & {lang for _, lang, _, sink in judged if sink}
    out = Picked()
    for rel, lang, source, sink in judged:
        if not lang:
            out.alone.append(rel)
            out.cross.append(rel)
            out.unjudged.append(rel)
            continue
        if source and sink:
            out.alone.append(rel)
        if lang in both and (source or sink):
            out.cross.append(rel)
            (out.sources if source else out.sinks).setdefault(lang, []).append(rel)
    return out


def worth_reading(root: Path, files: list[str], cross_file: bool = True) -> list[str]:
    """The files to hand to Opengrep, of the source files given: the ones a rule could report
    in, and following data across files, also the ones its data comes from (see pick)."""
    picked = pick(root, files)
    return picked.cross if cross_file else picked.alone


def cross_runs(picked: Picked, size: int) -> list[list[str]]:
    """The runs for following data across files, about `size` files each. Every run that gets a
    language's dangerous calls gets all of that language's request files too, since a request
    file left out of the run is a path lost (see pick). A language that fits in one run is one
    unit; a bigger one is split into units of its request files plus a share of its other files,
    at least as many as there are request files, so repeating them at most doubles what is
    parsed for that language (and a run can grow to twice the request files). Units are packed
    into runs in order and never split; a file we could not judge is a unit of its own."""
    units: list[list[str]] = []
    for lang in dict.fromkeys([*picked.sources, *picked.sinks]):
        src, rest = picked.sources.get(lang, []), picked.sinks.get(lang, [])
        if not rest:
            units.append(list(src))
            continue
        room = max(size - len(src), len(src), 1)
        units += [src + rest[i : i + room] for i in range(0, len(rest), room)]
    units += [[rel] for rel in picked.unjudged]
    runs: list[list[str]] = []
    for unit in units:
        if runs and len(runs[-1]) + len(unit) <= size:
            runs[-1] += unit
        else:
            runs.append(list(unit))
    return runs
