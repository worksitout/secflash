"""The rules for C/C++, shell scripts and Perl as the code pattern scan files them: our own line
rules (own_c.py, own_shell.py, own_perl.py) and the Opengrep rules that follow request data
through C and C++ (infra/code-patterns/opengrep/c-*.yaml). Existing categories and codes only.
Uses: core.findings, .rule_kinds. Used by: worker.jobs.code_patterns.rules, .rules_own.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import Rule

MEDIUM, INFO = Severity.medium, Severity.info

_COPY_FIX = (
    "Give every copy its size: snprintf(buf, sizeof buf, ...), strlcpy or a std::string, and "
    "check a length that comes from outside against the buffer's size before memcpy."
)
_FORMAT_FIX = 'Pass outside text as an argument of a fixed format: printf("%s", text).'
_PIPE_FIX = (
    "Download the script to a file, check its checksum or signature (sha256sum -c, gpg "
    "--verify), and only then run it."
)
_RM_FIX = (
    'Quote the variable and stop when it is empty: rm -rf -- "${DIR:?}/build", or check it with '
    '[ -n "$DIR" ] first.'
)
_WRITTEN_IN_FIX = (
    "Read the value from the environment or a secret store when the script runs, and replace "
    "the one written here: anyone who can read the repository has it."
)

C_SHELL_PERL_OWN: dict[str, Rule] = {
    # C and C++ (own_c.py): the switches and the copies; Opengrep follows request data (sf-c-*).
    "own-c-gets": Rule(
        "other", MEDIUM, "gets() reads a line of any length into a fixed-size buffer", _COPY_FIX
    ),
    "own-c-cin": Rule(
        "other",
        MEDIUM,
        "cin >> into a fixed-size char array reads a word of any length (before C++20)",
        "Read into a std::string, or limit the read first with cin.width(sizeof buf) or std::setw.",
    ),
    "own-c-copy": Rule(
        "other", MEDIUM, "Text copied into a fixed-size buffer with no length limit", _COPY_FIX
    ),
    "own-c-memcpy": Rule(
        "other",
        MEDIUM,
        "memcpy into a fixed-size buffer with a length that is not checked first",
        _COPY_FIX,
    ),
    "own-c-format": Rule(
        "other", MEDIUM, "printf-style call whose format is not fixed text", _FORMAT_FIX
    ),
    "own-c-shell": Rule(
        "shell", MEDIUM, "Shell command (system, popen, exec of sh -c) with outside text in it"
    ),
    "own-c-tls": Rule(
        "tls", MEDIUM, "Certificate or host name checks switched off for outgoing connections"
    ),
    "own-c-tmpfile": Rule(
        "other",
        INFO,
        "Temporary file name another program can guess and take first (tmpnam, mktemp)",
        "Use mkstemp() or tmpfile(), which create the file and open it in one step.",
    ),
    # Shell scripts (own_shell.py).
    "own-sh-pipe": Rule(
        "exec", MEDIUM, "Script downloaded and run straight away, unchecked", _PIPE_FIX
    ),
    "own-sh-eval": Rule(
        "shell", MEDIUM, "eval or sh -c runs a value from outside the script as shell code"
    ),
    "own-sh-sql": Rule("sql", MEDIUM, "Request data put into SQL text for a database client"),
    "own-sh-tls": Rule(
        "tls", MEDIUM, "Certificate or host key checks switched off in a script (curl -k...)"
    ),
    "own-sh-password": Rule(
        "password", MEDIUM, "Password written into a command in a script", _WRITTEN_IN_FIX
    ),
    "own-sh-secret": Rule(
        "password", MEDIUM, "Password, token or key written into a script", _WRITTEN_IN_FIX
    ),
    "own-sh-rm": Rule(
        "other",
        MEDIUM,
        "rm -r on a path that an empty or unquoted variable turns into / or several paths",
        _RM_FIX,
    ),
    # Perl (own_perl.py).
    "own-pl-sql": Rule("sql", MEDIUM, "Request data followed into SQL text for DBI"),
    "own-pl-sql-built": Rule("sql", INFO, "SQL text for DBI with a value pasted in"),
    "own-pl-shell": Rule(
        "shell", MEDIUM, "Command run through the shell with a value in it (system, backticks)"
    ),
    "own-pl-open2": Rule(
        "shell",
        MEDIUM,
        "open with two arguments and a name from a variable (a name ending in | runs a command)",
        "Use the three-argument form with a fixed mode: open(my $fh, '<', $path).",
    ),
    "own-pl-eval": Rule("exec", MEDIUM, "eval runs a string as Perl code"),
    "own-pl-path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "own-pl-ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "own-pl-deserialize": Rule(
        "exec", MEDIUM, "Request data followed into Storable or YAML loading"
    ),
    "own-pl-tls": Rule(
        "tls", MEDIUM, "Certificate or host name checks switched off for outgoing connections"
    ),
    "own-pl-debug": Rule(
        "debug",
        MEDIUM,
        "Perl errors with file names and lines sent to visitors (CGI::Carp fatalsToBrowser)",
    ),
}

# Opengrep (infra/code-patterns/opengrep/c-*.yaml): request data of a CGI program, FastCGI, the
# C/C++ web libraries and what a server reads from a socket, followed to SQL text, a shell
# command, a file path, an outgoing URL or the format of a printf-style call.
C_FLOWS: dict[str, Rule] = {
    "sf-c-sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "sf-c-shell": Rule("shell", MEDIUM, "Request data followed into a shell command"),
    "sf-c-path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "sf-c-ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "sf-c-format": Rule(
        "other", MEDIUM, "Request data followed into the format of a printf-style call", _FORMAT_FIX
    ),
}
