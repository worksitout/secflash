"""The prefilter's words for the Swift rules (Vapor, Hummingbird): where request data comes from
and the dangerous calls of each rule, as prefilter.py reads them (a need is names, then shapes).
Kept apart so prefilter.py stays one screenful per language family.
Uses: nothing. Used by: worker.jobs.code_patterns.prefilter (SOURCES, SINKS).
"""

Need = tuple[str, ...]

_REQ = "req|request|_req|httpRequest|context|ctx"

# Only a file of a server counts: in an iOS app `request` is a URLRequest, whose url and headers
# are the app's own (the mobile check reads that code).
_SERVER = r"(?m)^\s*(?:@testable\s+)?import\s+(?:Vapor|Hummingbird\w*)\b"

SOURCES: dict[str, list[Need]] = {
    "swift": [
        (
            _REQ,
            rf"\b(?:{_REQ})\s*\.\s*(?:query|content|parameters|headers|cookies|body|url|uri"
            r"|decode)\b",
            _SERVER,
        ),
    ],
}

SINKS: dict[str, list[Need]] = {
    "sf-swift-sql": [
        (
            "raw|unsafeRaw|SQLRaw|SQLQueryString",
            r"\braw\s*\(|\b(?:unsafeRaw|raw)\s*:|\bSQLRaw\b|\bSQLQueryString\b",
        ),
        (
            "PostgresQuery|simpleQuery|fetchAll|fetchOne|fetchCursor|sqlite3_exec"
            "|sqlite3_prepare_v2|sqlite3_prepare_v3",
        ),
        ("execute", r"\bexecute\s*\(\s*sql\s*:"),
    ],
    "sf-swift-shell": [
        ("arguments|launchedProcess|executableURL|launchPath|Process",),
        ("system|popen", r"\b(?:system|popen)\s*\("),
    ],
    "sf-swift-path": [
        (
            "createFile|removeItem|copyItem|moveItem|contentsOfDirectory|contentsOfFile"
            "|fileURLWithPath|FileHandle|fileio|toFile",
        ),
        ("contents", r"\bcontents\s*\(\s*atPath\s*:"),
    ],
    "sf-swift-ssrf": [
        ("client", r"\bclient\s*\.\s*(?:get|post|put|patch|delete|send)\s*\("),
        ("HTTPClientRequest|HTTPClient|URLRequest|dataTask",),
        ("get|post", r"\b(?:get|post)\s*\(\s*url\s*:"),
        ("data|download", r"\b(?:data|download)\s*\(\s*from\s*:"),
    ],
    "sf-swift-xss": [("Response|body", r"(?i)html")],
    "sf-swift-redirect": [("redirect",), ("location", r"\.location\b")],
}
