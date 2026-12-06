"""The Opengrep rules that follow request data through Go web code (net/http, gin, Echo, Fiber,
chi, gorilla/mux, httprouter, beego), as the code pattern scan files them
(infra/code-patterns/opengrep/go-*.yaml): under the same categories as the older languages' flows
and gosec's rules for the same holes, so one hole found by both is one finding.
Uses: core.findings, .rule_kinds. Used by: worker.jobs.code_patterns.rules.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import Rule

MEDIUM = Severity.medium

_FLOWS: dict[str, Rule] = {
    "sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "shell": Rule("shell", MEDIUM, "Request data followed into a command that is run"),
    "ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "xss": Rule("xss", MEDIUM, "Request data followed into an HTML response"),
    "redirect": Rule("redirect", MEDIUM, "Request data followed into the address of a redirect"),
    # The same category as gosec's G708.
    "template": Rule("template", MEDIUM, "Request data followed into the text of a template"),
}
GO_FLOWS = ("sql", "shell", "ssrf", "path", "xss", "redirect", "template")

GO_FLOW_RULES: dict[str, Rule] = {
    **{f"sf-go-{flow}": _FLOWS[flow] for flow in GO_FLOWS},
}
