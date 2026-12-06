"""What one tool rule files as in the code pattern scan (Rule), and the texts several rules share.
Split out of rules.py so the tables of our own line rules (rules_own.py) can use them too.
Uses: core.findings. Used by: worker.jobs.code_patterns.rules, .rules_own.
"""

from dataclasses import dataclass

from core.findings import Severity

TLS_OPTION = "Certificate checks turned off only when the app's own setting asks for it"
SHELL_OPTION = "Shell command run only when the app's own setting allows it"
COOKIE_KEY = "Key that signs or encrypts cookies written in the code"
COOKIE_KEY_FIX = (
    "For a key that signs session cookies: read it from an environment variable or your secret "
    "store, and replace it with a new long random one. Anyone who read the old one can forge a "
    "session; changing it signs everyone out once."
)


@dataclass(frozen=True)
class Rule:
    category: str
    level: Severity  # the most this rule can be; the tool's own low severity lowers it to info
    what: str  # one line in plain words; never the tool's message (it can quote code)
    fix: str = ""  # added to the category's fix when the finding holds this rule
