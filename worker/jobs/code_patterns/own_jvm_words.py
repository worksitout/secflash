"""Where request data comes from in Java and Kotlin server code, for SecFlash's own line
rules: the servlet request by its usual names, the parameters Spring and JAX-RS fill from it
(@RequestParam String q, @PathVariable id: String) with their types, the calls that make a
number of a value, and the ones that hand it back reshaped. Written from the servlet API's and
Spring's own documentation.
Uses: re. Used by: worker.jobs.code_patterns.own_follow.
"""

import re

REQUEST = re.compile(
    r"(?<![\w.])(?:request|req|httpRequest|servletRequest|httpServletRequest|webRequest)\s*\.\s*"
    r"(?:getParameter|getParameterValues|getParameterMap|getHeader|getHeaders|getQueryString"
    r"|getCookies|getInputStream|getReader|getRequestURI|getPathInfo|getPart|getParts)\b"
)
NUMBERS = (
    r"Integer\s*\.\s*(?:parseInt|valueOf)|Long\s*\.\s*(?:parseLong|valueOf)"
    r"|Double\s*\.\s*parseDouble|Boolean\s*\.\s*parseBoolean|UUID\s*\.\s*fromString"
)
_RESHAPES = (
    r"String\.valueOf|String\.format|String|URLDecoder\.decode|ByteArrayInputStream|StringReader"
    r"|InputStreamReader|BufferedReader|InputSource|StreamSource|Paths\.get|Path\.of|File|URL|URI"
    r"|URI\.create|Objects\.requireNonNull"
)
PARAM = re.compile(
    r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|RequestPart|QueryParam"
    r"|PathParam|FormParam|HeaderParam|MatrixVariable)\b(?:\s*\([^()]*\))?\s*"
    r"(?:(?:final\s+)?(?P<jtype>[A-Za-z_][\w.]*(?:<[^<>()]*>)?(?:\[\])?)\s+(?P<jname>[a-z_]\w*)"
    r"\s*(?=[,)])|(?P<kname>[a-z_]\w*)\s*:\s*(?P<ktype>[A-Za-z_][\w.]*))"
)
NOT_TEXT = re.compile(
    r"(?:int|long|short|double|float|boolean|Integer|Int|Long|Short|Double|Float|Boolean"
    r"|BigDecimal|BigInteger|UUID|LocalDate|LocalDateTime|Instant|Date)"
)
PACKAGE = re.compile(r"^(?:[a-z_][a-z0-9_]*\.)+(?=[A-Z])")
RESHAPES = re.compile(_RESHAPES)
CALLEE = re.compile(r"(?<![\w.])(?:new\s+)?(?P<callee>[A-Za-z_]\w*(?:\s*\.\s*\w+)*)\s*\(")
