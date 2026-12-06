"""The rules for Swift, Phoenix templates (EEx, HEEx, LEEx), Groovy and PowerShell as the code
pattern scan files them: our own line rules (own_swift.py, own_eex.py, own_groovy.py,
own_powershell.py). The Opengrep rules for Swift (sf-swift-*) are in rules.py. Existing
categories and codes only.
Uses: core.findings, .rule_kinds. Used by: worker.jobs.code_patterns.rules_own.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import Rule

MEDIUM, INFO = Severity.medium, Severity.info

_WRITTEN_IN_FIX = (
    "Read the value from the environment or a secret store when the script runs, and replace "
    "the one written here: anyone who can read the repository has it."
)
_PIPE_FIX = (
    "Download the script to a file, check its hash or signature (Get-FileHash, "
    "Get-AuthenticodeSignature), and only then run it."
)
_PIPELINE_FIX = (
    "Hand the value to the shell as an environment variable in single quotes: "
    'withEnv(["BRANCH=${params.BRANCH}"]) { sh \'git checkout "$BRANCH"\' }. Groovy then '
    "pastes nothing into the command line."
)
_GSTRING_FIX = (
    "Write the step in single quotes so the shell reads the variable, not Groovy: "
    "sh 'curl -u \"$USER:$PASS\" ...'. Groovy pasting it in puts the secret in the process list."
)

SWIFT_EEX_GROOVY_PS_OWN: dict[str, Rule] = {
    # Swift servers and tools (own_swift.py); Opengrep follows request data (sf-swift-*).
    "own-swift-sql": Rule("sql", MEDIUM, "Request data written into SQL text as it is"),
    "own-swift-sql-built": Rule("sql", INFO, "SQL text with a value written in as it is"),
    "own-swift-shell": Rule(
        "shell", MEDIUM, "Command line built from a value, run through a shell"
    ),
    "own-swift-tls-off": Rule(
        "tls", MEDIUM, "Certificate checks switched off for outgoing connections"
    ),
    "own-swift-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-swift-cors": Rule(
        "cors", MEDIUM, "Every website allowed to call the app with the visitor's sign-in"
    ),
    "own-swift-jwt-secret": Rule(
        "jwt", MEDIUM, "Signing key for sign-in tokens written in the code"
    ),
    # Phoenix templates (own_eex.py): raw/1, Phoenix.HTML.raw and {:safe, ...}.
    "own-ex-xss": Rule(
        "xss", MEDIUM, "Request data printed into a page without escaping (raw, {:safe, ...})"
    ),
    "own-ex-xss-value": Rule(
        "xss", INFO, "A stored value printed into a page without escaping (raw, {:safe, ...})"
    ),
    # Groovy: Grails apps, Jenkins pipelines and scripts (own_groovy.py).
    "own-groovy-shell": Rule("shell", MEDIUM, "Request data followed into a shell command"),
    "own-groovy-pipeline-shell": Rule(
        "shell",
        MEDIUM,
        "Build parameter or pull request value pasted into a pipeline's shell step",
        _PIPELINE_FIX,
    ),
    "own-groovy-eval": Rule(
        "exec", MEDIUM, "Text run as Groovy code (evaluate, GroovyShell, Eval)"
    ),
    "own-groovy-sql": Rule("sql", MEDIUM, "Request data followed into SQL or HQL text"),
    "own-groovy-sql-built": Rule(
        "sql", INFO, "SQL or HQL text joined from pieces with a value in it"
    ),
    "own-groovy-path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "own-groovy-redirect": Rule(
        "redirect", MEDIUM, "Request data followed into the address of a redirect"
    ),
    "own-groovy-xss": Rule("xss", MEDIUM, "Request data sent back as HTML (render)"),
    "own-groovy-secret": Rule(
        "password",
        MEDIUM,
        "Password, token or key written into a pipeline or script",
        _WRITTEN_IN_FIX,
    ),
    "own-groovy-secret-gstring": Rule(
        "password",
        MEDIUM,
        "Secret from withCredentials pasted into a shell step by Groovy",
        _GSTRING_FIX,
    ),
    # PowerShell (own_powershell.py).
    "own-ps-iex": Rule("exec", MEDIUM, "Text run as PowerShell code (Invoke-Expression)"),
    "own-ps-download-run": Rule(
        "exec", MEDIUM, "Script downloaded and run straight away, unchecked", _PIPE_FIX
    ),
    "own-ps-shell": Rule(
        "shell", MEDIUM, "Command line built from a value, run through cmd or another shell"
    ),
    "own-ps-sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "own-ps-sql-built": Rule("sql", INFO, "SQL text for Invoke-Sqlcmd with a value pasted in"),
    "own-ps-tls-off": Rule(
        "tls", MEDIUM, "Certificate checks switched off for outgoing connections"
    ),
    "own-ps-password": Rule(
        "password",
        MEDIUM,
        "Password written into the script (ConvertTo-SecureString -AsPlainText)",
        _WRITTEN_IN_FIX,
    ),
    "own-ps-secret": Rule(
        "password", MEDIUM, "Password, token or key written into a script", _WRITTEN_IN_FIX
    ),
}
