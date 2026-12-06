"""The prefilter's words for the Java and Kotlin rules (infra/code-patterns/opengrep/java-*,
kt-*.yaml): where request data comes from (servlet getters, Spring's and JAX-RS's annotated
parameters and handler methods, Ktor's call) and the dangerous calls of each rule, as prefilter.py
reads them (a need is names, then shapes).
Kept apart so prefilter.py stays one screenful per language family.
Uses: nothing. Used by: worker.jobs.code_patterns.prefilter (SOURCES, SINKS).
"""

Need = tuple[str, ...]

# What is read off a servlet, WebRequest or WebFlux request (the list in the rules' sources).
_GETTERS = (
    "getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders"
    "|getHeaderNames|getCookies|getQueryString|getInputStream|getReader|getRequestURI|getPathInfo"
    "|getPart|getParts|getQueryParams|queryParam|queryParams|pathVariable|pathVariables"
    "|bodyToMono|bodyToFlux|formData|multipartData"
)
# Kotlin reads the same getters as properties: request.queryString, request.inputStream.
_KT_PROPS = (
    "parameterMap|parameterNames|headerNames|cookies|queryString|inputStream|reader|requestURI"
    "|pathInfo|parts|awaitBody|awaitBodyOrNull|awaitFormData"
)
_KT_REQ = (
    r"\b(?:request|req|httpRequest|servletRequest|httpServletRequest|webRequest|serverRequest)"
)
_PARAMS = (
    "RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute"
    "|MatrixVariable|RequestPart|QueryParam|PathParam|FormParam|HeaderParam|CookieParam"
    "|MatrixParam|BeanParam|QueryValue"
)
_MAPPINGS = "GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping"
_JAXRS = "GET|POST|PUT|DELETE|PATCH"
_KTOR = (
    "parameters|queryParameters|receiveText|receiveParameters|receiveMultipart|receiveChannel"
    "|receiveStream|receive|receiveNullable|receiveOrNull"
)
_JDBC = (
    "executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall"
    "|createQuery|createNativeQuery|createSQLQuery"
)
_JDBC_TEMPLATE = (
    "query|queryForObject|queryForList|queryForMap|queryForRowSet|queryForStream|update|batchUpdate"
)
_HTTP_CLIENT = (
    "openConnection|openStream|newBuilder|connect|WebClient|RestClient|baseUrl|getForObject"
    "|getForEntity|postForObject|postForEntity|postForLocation|patchForObject|headForHeaders"
    "|exchange"
)
_FILES = (
    "File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|PrintStream"
    "|Paths|Path"
    "|Files|FileUtils|FileSystemResource|PathResource|ClassPathResource|getResource"
    "|getResourceAsStream"
)


def _sources(kotlin: bool) -> list[Need]:
    out: list[Need] = [
        (_GETTERS,),
        (_PARAMS,),
        ("Body|Header", r"@(?:Body|Header)\b"),
        (_MAPPINGS,),
        (_JAXRS, rf"@(?:{_JAXRS})\b"),
    ]
    if kotlin:
        out += [
            (_KT_PROPS, rf"{_KT_REQ}\s*\??\.\s*(?:{_KT_PROPS})\b"),
            (_KTOR, r"\bcall\s*\.\s*(?:request\s*\.\s*)?(?:parameters|queryParameters|receive)"),
            (
                "request",
                r"\bcall\s*\.\s*request\s*\.\s*(?:headers|cookies|uri|path|queryString|header)\b",
            ),
        ]
    return out


SOURCES: dict[str, list[Need]] = {"java": _sources(False), "kotlin": _sources(True)}

_SINKS: dict[str, list[Need]] = {
    "sql": [
        (_JDBC,),
        (
            "execute",
            r"(?i)(?:stmt|statement|jdbc\w*|template|createStatement\(\s*\))\s*\.\s*execute\s*\(",
        ),
        (_JDBC_TEMPLATE, r"(?i)(?:jdbc\w*|template)\s*\.\s*(?:query|update|batchUpdate)\w*\s*[(<]"),
        ("nativeSQL|createSelectionQuery|createMutationQuery|createNativeMutationQuery",),
    ],
    "shell": [("exec|ProcessBuilder|command|CommandLine",)],
    "code": [
        (
            "eval|evaluate|ScriptEngine|ELProcessor|GroovyShell|parseExpression|Ognl|MVEL"
            "|createValueExpression|createMethodExpression|createExpression|createScript"
            "|forName|loadClass|parse",
        ),
    ],
    "deserialize": [
        (
            "ObjectInputStream|XMLDecoder|fromXML|XStream|HessianInput|Hessian2Input"
            "|SerializationUtils|Yaml|enableDefaultTyping|activateDefaultTyping",
        ),
    ],
    "path": [(_FILES,), ("resolve|resolveSibling|getPath|respondFile",)],
    "ssrf": [
        (_HTTP_CLIENT,),
        ("HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|HttpHead|HttpOptions|Request|Jsoup",),
        ("uri|url", r"\.\s*(?:uri|url)\s*\("),
        ("target", r"(?i)client(?:\(\))?\s*\.\s*target\s*\("),
        ("Fuel|httpGet|httpPost|URL|URI|readText|readBytes",),
        (
            "get|post|put|patch|delete|head|request|prepareGet|preparePost",
            r"(?i)client(?:\(\))?\s*\.\s*(?:get|post|put|patch|delete|head|request|prepare\w+)\s*[(<{]",
        ),
        ("put|delete|execute", r"(?i)(?:template|rest)\s*\.\s*(?:put|delete|execute)\s*\("),
    ],
    "redirect": [
        ("sendRedirect|RedirectView|seeOther|temporaryRedirect|permanentRedirect|respondRedirect",),
        ("setHeader|addHeader|header", r"""(?i)["']location["']|\bLOCATION\b|\bLocation\b"""),
        ("redirect", r'"redirect:'),
        # Kotlin: "redirect:$next", one template (and the rule's own pattern, $URL).
        ("", r'"redirect:/?\$|\$URL\b'),
    ],
    "xss": [
        ("getWriter|getOutputStream|writer|outputStream",),
        ("RestController|ResponseBody|Produces",),
        ("respondText", r"ContentType\s*\.\s*Text\s*\.\s*Html"),
        # kotlinx.html: +text inside unsafe { } (and the rule's own pattern, +$TEXT).
        ("", r"\bunsafe\s*\{|\+\$TEXT\b"),
    ],
    "ldap": [("search",)],
    "xpath": [("evaluate|compile|evaluateExpression",)],
}
_JAVA = ("sql", "shell", "code", "deserialize", "path", "ssrf", "redirect", "xss", "ldap", "xpath")
_KOTLIN = ("sql", "shell", "code", "deserialize", "path", "ssrf", "redirect", "xss")

SINKS: dict[str, list[Need]] = {
    **{f"sf-java-{flow}": _SINKS[flow] for flow in _JAVA},
    **{f"sf-kt-{flow}": _SINKS[flow] for flow in _KOTLIN},
}
# Kotlin's Exposed runs exec("...") in a transaction.
SINKS["sf-kt-sql"] = [*_SINKS["sql"], ("exec",)]
