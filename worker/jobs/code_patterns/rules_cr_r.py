"""The Opengrep rules that follow request data through Crystal (Kemal, Lucky, Amber) and R (Shiny,
plumber), as the code pattern scan files them (infra/code-patterns/opengrep/cr-*, r-*.yaml): under
the same categories as the older languages' flows, so a finding gets the same code, fix and
confidence whatever the language.
Uses: core.findings, .rule_kinds. Used by: worker.jobs.code_patterns.rules.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import Rule

MEDIUM = Severity.medium

_FLOWS: dict[str, Rule] = {
    "sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "shell": Rule("shell", MEDIUM, "Request data followed into a shell command"),
    "code": Rule("exec", MEDIUM, "Request data followed into a call that runs it as code"),
    "ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "xss": Rule("xss", MEDIUM, "Request data followed into an HTML response"),
    "redirect": Rule("redirect", MEDIUM, "Request data followed into the address of a redirect"),
}
# Crystal is compiled: no eval, and JSON and YAML build typed objects.
CR_FLOWS = ("sql", "shell", "ssrf", "path", "xss", "redirect")
# R adds code run from text (parse(text = ), do.call by name, unserialize).
R_FLOWS = (*CR_FLOWS, "code")

CR_R_FLOWS: dict[str, Rule] = {
    **{f"sf-cr-{flow}": _FLOWS[flow] for flow in CR_FLOWS},
    **{f"sf-r-{flow}": _FLOWS[flow] for flow in R_FLOWS},
}
