"""The prefilter's words for the Crystal rules (Kemal, Lucky, Amber) and the R rules (Shiny,
plumber): where request data comes from and the dangerous calls of each rule, as prefilter.py
reads them (a need is names, then shapes). In R, $ reads a part (input$name), so an R text is
split there before its names are read (prefilter.names).
Kept apart so prefilter.py stays one screenful per language family.
Uses: nothing. Used by: worker.jobs.code_patterns.prefilter (SOURCES, SINKS).
"""

Need = tuple[str, ...]

# Text with HTML tags and a value put in (#{...}) on one line: a Kemal handler's answer.
_CR_HTML = r"<[a-zA-Z!/][^\n]*#\{|#\{[^\n]*<[a-zA-Z!/]"
_R_REQUEST = (
    r"\b(?:req|request)\s*\$\s*(?:args|argsQuery|argsBody|argsPath|body|postBody|bodyRaw"
    r"|QUERY_STRING|PATH_INFO|cookies|HEADERS|HTTP_)"
)
# A plumber endpoint's comment block (#* @get /path).
_R_PLUMBER = r"(?m)^\s*#\*\s*@(?:get|post|put|delete|patch|head|options|use|serializer|param)\b"
_R_ROUTES = "pr_get|pr_post|pr_put|pr_delete|pr_patch|pr_head|pr_handle"

SOURCES: dict[str, list[Need]] = {
    # Kemal's env.params / env.request, Lucky's and Amber's params and request.
    "crystal": [("params|request",)],
    "r": [
        ("input", r"\binput\s*(?:\$|\[\[)"),
        ("session|getQueryString", r"\bsession\s*\$\s*clientData|\bgetQueryString\s*\("),
        ("req|request", _R_REQUEST),
        (_R_ROUTES,),
        ("function", _R_PLUMBER),
    ],
}

SINKS: dict[str, list[Need]] = {
    "sf-cr-sql": [
        ("query|query_one|query_all|query_each|exec|scalar|unprepared|where|RawQuery",),
        ("all|first", r"\b[A-Z]\w*\s*\.\s*(?:all|first)\s*\(\s*\""),
    ],
    "sf-cr-shell": [("system|Process",)],
    "sf-cr-path": [("File|Dir|FileUtils|send_file",)],
    "sf-cr-ssrf": [("Client|Crest|Halite",)],
    "sf-cr-redirect": [("redirect|redirect_to|Location",)],
    "sf-cr-xss": [
        ("print|puts|response", r"\bresponse\b"),
        ("raw",),
        # A route's block, whose last value is the answer: get "/path" do |env|.
        ("do", r"\"/[^\"\n]*\"\s*do\s*\|"),
        # The rule's own pattern is a metavariable ($HTML) with a regex on the text.
        ("", rf"{_CR_HTML}|\$HTML\b"),
    ],
    "sf-r-sql": [
        ("dbGetQuery|dbExecute|dbSendQuery|dbSendStatement|sqlQuery|sqldf|sql",),
    ],
    "sf-r-shell": [
        ("system|shell|pipe|system2|run|process|exec_wait|exec_internal|exec_background",),
    ],
    "sf-r-code": [
        ("parse|str2lang|str2expression|parse_expr|parse_exprs|eval|do|match|source|unserialize",),
    ],
    "sf-r-path": [
        (
            "readLines|readRDS|load|read|csv|csv2|table|delim|read_csv|read_tsv|read_delim"
            "|read_lines|read_file|read_rds|fread|read_excel|read_json|file|remove|unlink|copy"
            "|rename|includeHTML|includeMarkdown|includeText|include_file|include_html|include_md"
            "|file_delete|file_copy|file_move|writeLines|saveRDS|write|write_csv|cat|save",
        ),
    ],
    "sf-r-xss": [("HTML|runjs",)],
    "sf-r-ssrf": [
        (
            "GET|POST|PUT|PATCH|DELETE|HEAD|VERB|request|curl|curl_fetch_memory|curl_fetch_disk"
            "|curl_download|getURL|getURLContent|read_html|read_xml|download|url",
        ),
    ],
    "sf-r-redirect": [("setHeader", r"""['"][Ll]ocation['"]""")],
}
