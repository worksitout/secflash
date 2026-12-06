"""The prefilter's words for the Dart, Scala and Lua rules: where request data comes from and
the dangerous calls of each rule, as prefilter.py reads them (a need is names, then shapes).
Kept apart so prefilter.py stays one screenful per language family.
Uses: nothing. Used by: worker.jobs.code_patterns.prefilter (SOURCES, SINKS).
"""

Need = tuple[str, ...]

_DOT = r"\s*[?!]?\.\s*"  # a.b, a?.b, a!.b


def _on(objects: str, names: str) -> str:
    """One of the names, called on one of the objects."""
    return rf"(?<![\w$.])(?:{objects}){_DOT}(?:{names})\s*[(<]"


# What the Dart rules take as request data (the list in infra/code-patterns/opengrep/dart-*).
_DART_DB = (
    r"[\w.]*(?:db|database|conn|connection|pool|client|session|tx|txn|transaction|executor"
    r"|batch|sqlite3?|pg|postgres|mysql|sql)"
)
_DART_VERBS = "get|post|put|patch|delete|head|read|getUri|postUri|request|download"

# The Scala rules (infra/code-patterns/opengrep/scala-*).
_SCALA_SHELL = r'"(?:(?:/usr)?/bin/)?(?:sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh)"'
_SCALA_DIRECTIVES = (
    "parameter|parameters|formField|formFields|headerValueByName|optionalHeaderValueByName"
    "|cookie|optionalCookie|entity|extractUri|extractRequest|parameterMap|parameterMultiMap"
    "|parameterSeq|formFieldMap|formFieldMultiMap|formFieldSeq|headerValue|optionalHeaderValue"
    "|extractRequestEntity|extractUnmatchedPath|Segment|Segments|Remaining|RemainingPath"
)

SOURCES: dict[str, list[Need]] = {
    "dart": [
        ("request|req|_request|httpRequest",),
        ("queryParameters|queryParametersAll|pathParameters|getInitialUri|getInitialLink",),
        ("getInitialAppLink",),
        # shelf_router and dart_frog: a route's text parameters.
        ("Request|RequestContext",),
    ],
    "scala": [
        ("request|req|implicitRequest|rq|httpRequest",),
        ("bindFromRequest|params|multiParams",),
        # Play: the parameters of an action that conf/routes fills.
        ("Action|action",),
        # Akka and Pekko HTTP directives.
        (_SCALA_DIRECTIVES,),
    ],
    "lua": [
        ("get_uri_args|get_post_args|get_headers|get_body_data|raw_header",),
        (
            "var",
            rf"\bngx{_DOT}var{_DOT}(?:arg_|args|query_string|request_uri|uri|document_uri|request_body|http_|cookie_)",
        ),
        # Lapis, Kong, APISIX and LuCI.
        ("self", rf"\bself{_DOT}(?:params|req|cookies)\b"),
        ("kong", rf"\bkong{_DOT}request{_DOT}"),
        ("core", rf"\bcore{_DOT}request{_DOT}"),
        ("formvalue|content", rf"\bhttp{_DOT}(?:formvalue|content)\s*\("),
    ],
}

SINKS: dict[str, list[Need]] = {
    "sf-dart-sql": [
        (
            "rawQuery|rawInsert|rawUpdate|rawDelete|customSelect|customStatement|customUpdate"
            "|customInsert|mappedResultsQuery|Sql",
        ),
        ("execute|query|select|prepare", "(?i)" + _on(_DART_DB, "execute|query|select|prepare")),
        ("query|update|delete", r"\b(?:where|orderBy|groupBy|having)\s*:"),
    ],
    "sf-dart-shell": [("Process",)],
    "sf-dart-path": [("File|Directory|Link|createFileHandler|createStaticHandler",)],
    "sf-dart-ssrf": [
        ("http|getUrl|postUrl|putUrl|patchUrl|deleteUrl|headUrl|openUrl",),
        (_DART_VERBS, "(?i)" + _on(r"[\w.]*(?:client|dio)|Dio\(\s*\)", _DART_VERBS)),
    ],
    "sf-dart-xss": [("Response", "(?i)html"), ("write|writeln", rf"ContentType{_DOT}html\b")],
    "sf-dart-redirect": [
        ("found|seeOther|movedPermanently|redirect",),
        ("Response", "(?i)location"),
    ],
    "sf-scala-sql": [
        (
            "SQL|SQLSyntax|Fragment|executeQuery|executeUpdate|executeLargeUpdate"
            "|prepareStatement|addBatch",
        ),
        (
            "execute",
            "(?i)" + _on(r"[\w.]*(?:stmt|statement)|[\w.]*createStatement\(\s*\)", "execute"),
        ),
        # Slick and Quill: #$ inside sql"...".
        ("", r'\b(?:sql|sqlu|tsql|infix)"[^"\n]*#\$'),
    ],
    "sf-scala-shell": [
        ("Seq|List|Array", _SCALA_SHELL),
        ("Process|Runtime|ProcessBuilder|lazyLines|lineStream",),
        ("", r"\.\s*!!?(?!=)"),  # scala.sys.process's ! and !!
    ],
    "sf-scala-path": [
        (
            "Source|FileInputStream|FileOutputStream|FileReader|FileWriter|Files|sendFile"
            "|sendPath|getFromFile|getFromDirectory|getFromBrowseableDirectory"
            "|getFromBrowseableDirectories|StaticFile|os",
        ),
    ],
    "sf-scala-ssrf": [
        ("basicRequest|quickRequest|HttpRequest|fromURL|URL|requests|Http",),
        ("url|expect", r"(?i)\b\w*(?:ws|wsclient|client|httpclient)\s*\.\s*(?:url|expect)\b"),
    ],
    "sf-scala-xss": [("Html|HtmlFormat",), ("as|HttpEntity", "(?i)html")],
    "sf-scala-redirect": [
        ("Redirect|SeeOther|TemporaryRedirect|PermanentRedirect|MovedPermanently|Found|redirect",),
    ],
    "sf-scala-deserialize": [
        ("ObjectInputStream|fromXML|readClassAndObject|SerializationUtils",),
    ],
    "sf-lua-sql": [
        ("query|send_query|execute", r":\s*(?:query|send_query|execute)\s*\("),
        ("query|select|raw", rf"\bdb{_DOT}(?:query|select|raw)\s*\("),
    ],
    "sf-lua-shell": [
        ("execute|popen", rf"\b(?:os{_DOT}execute|io{_DOT}popen)\s*\("),
        (
            "run|spawn|exec|call",
            rf"\b(?:shell{_DOT}run|pipe{_DOT}spawn|sys{_DOT}(?:exec|call)|util{_DOT}exec)\s*\(",
        ),
    ],
    "sf-lua-code": [("load|loadstring|loadfile|dofile|require|eval|compile",)],
    "sf-lua-path": [
        (
            "open|lines|remove|rename|dir|mkdir|rmdir|attributes|exec|capture",
            rf"\b(?:io|os|lfs|ngx|location){_DOT}(?:open|lines|remove|rename|dir|mkdir|rmdir"
            r"|attributes|exec|capture)\s*\(",
        ),
    ],
    "sf-lua-ssrf": [
        ("request_uri|set_current_peer",),
        ("connect", r":\s*connect\s*\("),
        ("request", rf"\bhttp{_DOT}request\s*\("),
    ],
    "sf-lua-xss": [("say|print", r"(?i)\bheader\b[^\n]*content[-_]type[^\n]*html")],
    "sf-lua-redirect": [
        ("redirect",),
        ("header", r"(?i)\bheader\s*(?:\.\s*location|\[\s*['\"]location)"),
    ],
}
