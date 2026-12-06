"""The Opengrep rules that follow request data through Java and Kotlin servers (Spring MVC and
WebFlux, servlets, JAX-RS, Micronaut; Ktor for Kotlin), as the code pattern scan files them
(infra/code-patterns/opengrep/java-*, kt-*.yaml): under the same categories as our own Java line
rules (own-java-*) and the other languages' flows, so a place both report is one place of one
finding (code_patterns.to_findings), and the traced one keeps its flow.
Uses: core.findings, .rule_kinds. Used by: worker.jobs.code_patterns.rules.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import Rule

MEDIUM = Severity.medium

_FLOWS: dict[str, Rule] = {
    "sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "shell": Rule("shell", MEDIUM, "Request data followed into a command"),
    "code": Rule("exec", MEDIUM, "Request data followed into a call that runs it as code"),
    "deserialize": Rule(
        "exec", MEDIUM, "Request data followed into a loader that can build any object"
    ),
    "ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "xss": Rule("xss", MEDIUM, "Request data followed into an HTML response"),
    "redirect": Rule("redirect", MEDIUM, "Request data followed into the address of a redirect"),
    # No category of their own: filed with the other patterns, the fix says what to do.
    "ldap": Rule(
        "other",
        MEDIUM,
        "Request data followed into an LDAP search filter",
        "For LDAP: escape the value for a filter (LdapEncoder.filterEncode) or pass it as a "
        "filter argument ({0}) that the directory escapes itself.",
    ),
    "xpath": Rule(
        "other",
        MEDIUM,
        "Request data followed into an XPath query",
        "For XPath: keep the query fixed and give the value as an XPath variable "
        "(XPathVariableResolver), never pasted into the query text.",
    ),
}
JAVA_FLOWS = ("sql", "shell", "code", "deserialize", "ssrf", "path", "xss", "redirect")
JAVA_ONLY = ("ldap", "xpath")  # the directory and XML query kinds, seen in Java servers
KOTLIN_FLOWS = JAVA_FLOWS

JVM_FLOWS: dict[str, Rule] = {
    **{f"sf-java-{flow}": _FLOWS[flow] for flow in (*JAVA_FLOWS, *JAVA_ONLY)},
    **{f"sf-kt-{flow}": _FLOWS[flow] for flow in KOTLIN_FLOWS},
}
