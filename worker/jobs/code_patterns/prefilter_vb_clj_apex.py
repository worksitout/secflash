"""The prefilter's words for the VB.NET, Clojure and Apex rules: where request data comes from and
the dangerous calls of each rule, as prefilter.py reads them (a need is names, then shapes).
Kept apart so prefilter.py stays one screenful per language family.
Uses: nothing. Used by: worker.jobs.code_patterns.prefilter (SOURCES, SINKS).
"""

Need = tuple[str, ...]

# What the VB.NET rules take as request data (the list in infra/code-patterns/opengrep/vb-*).
_VB_RESULTS = (
    "ActionResult|IActionResult|JsonResult|ContentResult|ViewResult|FileResult|RedirectResult"
    "|IHttpActionResult|HttpResponseMessage"
)

SOURCES: dict[str, list[Need]] = {
    "vb": [
        ("Request|RouteData",),
        ("Text", r"\b(?:txt|tb)[A-Z0-9_]\w*\s*\.\s*Text\b"),
        (_VB_RESULTS,),
    ],
    # A Ring request map's keys (:params, :query-params... are read as their last word) and
    # Compojure's routes.
    "clojure": [
        ("params|parameters|headers|body",),
        ("GET|POST|PUT|DELETE|PATCH|ANY",),
    ],
    # Visualforce parameters, Apex REST, and methods a component or a client calls.
    "apex": [
        ("ApexPages|currentPageReference|RestContext",),
        ("AuraEnabled|RemoteAction|InvocableMethod|HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete",),
    ],
}

SINKS: dict[str, list[Need]] = {
    "sf-vb-sql": [
        (
            "SqlCommand|OleDbCommand|OdbcCommand|MySqlCommand|NpgsqlCommand|SQLiteCommand"
            "|OracleCommand|SqlDataAdapter|OleDbDataAdapter|MySqlDataAdapter|CommandText|SqlQuery"
            "|ExecuteSqlCommand|FromSqlRaw|ExecuteSqlRaw",
        ),
        (
            "Query|Execute|ExecuteScalar",
            r"(?i)(?:connection|conn|db|database)\s*\.\s*(?:Query|Execute)",
        ),
    ],
    "sf-vb-shell": [("Process|ProcessStartInfo|Arguments|FileName|Shell",)],
    "sf-vb-path": [
        ("File|FileStream|StreamReader|StreamWriter|WriteFile|TransmitFile|PhysicalFile",)
    ],
    "sf-vb-xss": [
        ("Write|HtmlString",),
        ("Content", r"text/html"),
        (
            "Text|InnerHtml",
            r"(?i)\b(?:lbl|lit|label|literal|div|span)\w*\s*\.\s*(?:Text|InnerHtml)\s*=",
        ),
    ],
    "sf-vb-redirect": [("Redirect|RedirectPermanent|RedirectResult",)],
    # Clojure: the names are read as Python identifiers, so execute! is "execute" and
    # read-string is "read".
    "sf-clj-sql": [("query|execute|commands",)],
    "sf-clj-shell": [("sh|exec",)],
    "sf-clj-code": [("eval|read|load",)],
    "sf-clj-xss": [("raw",)],
    "sf-clj-path": [("slurp|spit|file|reader|writer|stream|File|response",)],
    "sf-clj-redirect": [("redirect|found|see",)],
    "sf-apex-sql": [("query|queryWithBinds|countQuery|getQueryLocator",)],
    "sf-apex-redirect": [
        ("PageReference",),
        ("addHeader|headers", r"""['"]Location['"]"""),
    ],
}
