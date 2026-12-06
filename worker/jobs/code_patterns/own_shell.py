"""SecFlash's own line rules for shell scripts (.sh, .bash, .zsh, .ksh): a script downloaded and
handed straight to a shell; eval or sh -c of a value from outside (a CGI variable, followed through
the script's variables, or the script's own arguments); CGI request data in the SQL text given to
mysql, psql or sqlite3; certificate and host-key checks switched off; passwords and secrets written
into the script; rm -r on a path that an empty variable turns into / or splits into several.
Written from the GNU Bash manual and the curl, wget, git, OpenSSH and npm manuals; none comes from
another scanner's rule set. Tests and copied-in code are left alone.
Uses: re, .own (Module), .own_follow, .own_script_lang, worker.jobs.secret_triage.
Used by: worker.jobs.code_patterns.own.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from itertools import islice

from worker.jobs.code_patterns.own import Module
from worker.jobs.code_patterns.own_follow import Found, Source
from worker.jobs.code_patterns.own_script_lang import left_alone
from worker.jobs.code_patterns.own_text import close_of
from worker.jobs.secret_triage import is_placeholder

Check = Callable[[Source], Iterable[Found]]
MAX_PLACES = 100  # places one rule reports in one file
_LOCAL = re.compile(
    r"(?i)localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal|\.local\b|\.test\b|\.internal\b"
)
_MESSAGE = re.compile(r"^\s*(?:echo|printf|log\w*|info|warn\w*|die|fail\w*|usage|say)\b")


def _line(src: Source, at: int) -> str:
    """The line around an offset, without its comment."""
    return src.window(src.line(at), 0, 0, clean=True)


# --- a script downloaded and run as it comes ----------------------------------------------------
# curl(1) and wget(1) write the download to standard output with -o- / -O-; bash(1) "Process
# Substitution" and "Command Substitution". Downloading to a file and checking its checksum or
# signature before running it is the careful way and is not reported.

_FETCH = r"(?:curl|wget)\b"
_SHELLS = r"(?:sudo\s+(?:-\S+\s+)*)?(?:(?:/usr)?/bin/)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh|ash)\b"
_PIPED = re.compile(rf"(?<![\w/.-]){_FETCH}(?:[^\n|;&]|\\\n)*(?P<to>\|\s*{_SHELLS})")
_SUBSTITUTED = re.compile(
    rf"(?<![\w-])(?:(?:sh|bash|zsh|source)\s+|\.\s+)<\(\s*{_FETCH}"
    rf"|(?<![\w-])eval\s+\"?\$\(\s*{_FETCH}"
    rf"|(?<![\w/.-])(?:sh|bash|zsh)\s+-c\s+\"\$\(\s*{_FETCH}"
)


def _pipe(src: Source) -> Iterator[Found]:
    for rx in (_PIPED, _SUBSTITUTED):
        for m in rx.finditer(src.bare):
            if src.is_code(m.start()):
                # Reported where the shell takes it: the | line of a command over several lines.
                at = m.start("to") if "to" in m.groupdict() else m.start()
                yield src.found("own-sh-pipe", at)


# --- eval and sh -c of a value from outside -----------------------------------------------------
# bash(1) "eval": the arguments are read and run as one command. A value from a CGI request is
# followed through the script's variables (a flow); the script's own arguments are reported
# without one. eval of a fixed setup tool's output (ssh-agent, brew shellenv) is how those tools
# are meant to be used.

_EVAL = re.compile(r"(?<![\w-])eval\s+(?=\S)")
_SHELL_C = re.compile(
    r"(?<![\w/.-])(?:(?:/usr)?/bin/)?(?:sh|bash|zsh|dash|ksh)\s+(?:-\w+\s+)*-c\s+"
)
_ARGUMENTS = re.compile(r"\$\{?(?:[1-9]|@|\*)")
_SETUP_TOOL = re.compile(
    r"\$\(\s*(?:command\s+)?(?:\"?[\w./${}-]*/)?(?:ssh-agent|brew|direnv|pyenv|rbenv|nodenv|goenv"
    r"|jenv|plenv|dircolors|opam|conda|mamba|micromamba|mise|rtx|fnm|zoxide|starship|keychain"
    r"|gpg-agent|docker-machine|minikube|luarocks|perl|thefuck|kubectl|helm|gh|rustup|resize"
    r"|tput|locale|ssh-add|dbus-launch|gnome-keyring-daemon|asdf|nvm|volta|pdm|poetry|uv)\b"
)


# eval used for a variable whose name is put together from the script's own words (the shell
# before bash 4 has no other way): `eval echo "\$CERT_ID_${domain}"` reads it,
# `eval "${prefix}_KEY=\"\$value\""` sets it. Nothing but a name and an escaped $ is run.
# Each character is read one way only: `(?:[A-Za-z_]\w*)+` could split a long name in
# exponentially many ways before failing (fluxion.sh took minutes on one line).
_NAME_PART = r"(?:\w|\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*(?!\w))+"
_INDIRECT = re.compile(
    rf'(?:echo|printf\s+["\']?%s["\']?)\s+"?\\\$\{{?{_NAME_PART}\}}?"?'
    rf'|"?{_NAME_PART}=(?:\\"|\')?\\\$\{{?[A-Za-z_]\w*\}}?(?:\\"|\')?"?'
)

_FUNCTION = re.compile(r"(?m)^[ \t]*(?:function[ \t]+)?[A-Za-z_][\w.:-]*[ \t]*\([ \t]*\)[ \t]*\{")


def _function_bodies(src: Source) -> list[tuple[int, int]]:
    """The spans of the script's function bodies: there $1, $@ are what the caller handed in,
    usually the script's own values, not what the script was started with."""
    out = []
    for m in _FUNCTION.finditer(src.bare):
        close = close_of(src.bare, m.end() - 1, limit=len(src.bare))  # a body of any length
        if close < 0:
            # Quotes inside $( ) inside quotes can leave a brace unpaired in our reading: then
            # the body ends at the first "}" alone on a line, indented like the function's name.
            indent = re.match(r"\n?([ \t]*)", src.bare[m.start() : m.end()])
            end = re.compile(rf"(?m)^{re.escape(indent.group(1) if indent else '')}\}}[ \t]*$")
            found = end.search(src.bare, m.end())
            close = found.start() if found else -1
        if close > 0:
            out.append((m.end(), close))
    return out


# A function of the script that evals what it is given (`_exec() { eval "$@"; }`), and a call of
# it with a command line put together from variables: `_exec "chown -R \"$owner\" \"$dir\""`.
# The call is where outside text becomes shell code (acme.sh, CVE-2023-38198).
_EVALS_ARGS = re.compile(r"(?<![\w-])eval\s+\"?\$(?:@|\*|\{@\}|\{\*\}|1\b)")


def _wrapper_calls(src: Source) -> Iterator[int]:
    names = set()
    # Read on the text with its strings (a quote our reading pairs wrongly can hide a header in
    # the stripped text); the body ends at the first "}" alone on a line.
    for m in _FUNCTION.finditer(src.clean):
        end = re.compile(r"(?m)^[ \t]*\}[ \t]*$").search(src.clean, m.end())
        if end and _EVALS_ARGS.search(src.clean, m.end(), end.start()):
            names.add(re.search(r"([A-Za-z_][\w.:-]*)[ \t]*\(", m.group(0)).group(1))
    if not names:
        return
    words = "|".join(map(re.escape, sorted(names)))
    call = re.compile(
        rf"(?m)(?:^|[;&|(!]|\bthen|\bdo|\bif|\$\()[ \t]*(?:{words})[ \t]+\"((?:[^\"\\\n]|\\.)*)\""
    )
    for m in call.finditer(src.clean):
        line = m.group(1)
        # a command line (words) with a variable of the script in it, not only $1/$@ handed on
        if " " in line.strip() and re.search(r"(?<!\\)\$\{?[A-Za-z_]\w*", line):
            yield m.start(1)


def _eval(src: Source) -> Iterator[Found]:
    bodies = _function_bodies(src)
    for at in _wrapper_calls(src):
        if src.is_code(at - 1):
            yield src.found("own-sh-eval", at)
    for rx in (_EVAL, _SHELL_C):
        for m in rx.finditer(src.bare):
            if not src.is_code(m.start()):
                continue
            a = m.end()
            b = src.statement(a)[1]
            if rx is _SHELL_C:
                # Only the script after -c is shell code; the words after it are its $0, $1...
                first = re.match(r"\"[^\"\n]*\"|'[^'\n]*'|\S+", src.bare[a:b])
                b = a + first.end() if first else a
            arg = src.bare[a:b]
            if _SETUP_TOOL.search(arg) or re.search(rf"\$\(\s*{_FETCH}", arg):
                continue  # a setup tool's own output, or the download rule's case
            if rx is _EVAL and _INDIRECT.fullmatch(src.clean[a:b].strip().rstrip(")").strip()):
                continue  # a variable read or set by a name built from the script's words
            if origin := src.dirty(a, b):
                yield src.found("own-sh-eval", m.start(), origin)
            elif not any(x <= m.start() < y for x, y in bodies) and src.dirty(
                a, b, sources=_ARGUMENTS
            ):
                yield src.found("own-sh-eval", m.start())


# --- CGI request data in SQL text ---------------------------------------------------------------

_SQL_CLIENT = re.compile(
    r"(?<![\w/.-])(?:mysql|mariadb|psql|sqlite3|sqlcmd|clickhouse-client)\b[^\n;|&]*"
)
_QUOTED = re.compile(r"\"[^\"\n]*\"|\$\w+|\$\{\w+\}")


def _sql(src: Source) -> Iterator[Found]:
    for m in _SQL_CLIENT.finditer(src.bare):
        if not src.is_code(m.start()):
            continue
        for part in _QUOTED.finditer(src.bare, m.start(), m.end()):
            if origin := src.dirty(part.start(), part.end()):
                yield src.found("own-sh-sql", m.start(), origin)
                break


# --- certificate and host-key checks switched off -----------------------------------------------
# curl(1) -k/--insecure, wget(1) --no-check-certificate, git-config(1) http.sslVerify and
# GIT_SSL_NO_VERIFY, Node's NODE_TLS_REJECT_UNAUTHORIZED, Python's PYTHONHTTPSVERIFY,
# ssh_config(5) StrictHostKeyChecking, npm-config strict-ssl, pip --trusted-host. A local host or
# a health check is left alone.

_TLS = re.compile(
    r"(?<![\w/.-])curl\b[^\n;|&]*?\s(?:--insecure\b|-[a-zA-Z]*k[a-zA-Z]*\b)"
    r"|(?<![\w/.-])wget\b[^\n;|&]*?\s--no-check-certificate\b"
    r"|\bGIT_SSL_NO_VERIFY=['\"]?(?:1|true|yes)\b"
    r"|\bhttp\.sslVerify[= ]+['\"]?(?:false|0|no)\b"
    r"|\bNODE_TLS_REJECT_UNAUTHORIZED=['\"]?0\b"
    r"|\bPYTHONHTTPSVERIFY=['\"]?0\b"
    r"|\bStrictHostKeyChecking[= ]+['\"]?no\b"
    r"|\bnpm\s+config\s+set\s+strict-ssl\s+false\b"
    r"|\bpip3?\s+install\b[^\n;|&]*\s--trusted-host\b"
)


def _tls(src: Source) -> Iterator[Found]:
    if "health" in src.rel.lower():
        return
    for m in _TLS.finditer(src.clean):
        line = _line(src, m.start())
        if _MESSAGE.match(line) or _LOCAL.search(line) or "health" in line.lower():
            continue
        yield src.found("own-sh-tls", m.start())


# --- passwords and secrets written into the script ----------------------------------------------
# mysql(1) -p<password> and --password=, psql's PGPASSWORD, sshpass -p, curl -u user:password,
# docker login -p, an Authorization header, sudo -S fed by echo. Only a literal value: a variable
# ($DB_PASSWORD) is the right way and is left alone. The value itself is never kept.

_VALUE = r"(?P<v>'[^'\n]*'|\"[^\"\n]*\"|[^\s'\"|;&)]+)"
_PASSWORD_ARGS = tuple(
    re.compile(rx)
    for rx in (
        rf"(?<![\w/.-])(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n|;&]*?\s-p(?!\s){_VALUE}",
        rf"\s--password[= ](?!\s){_VALUE}",
        rf"(?<![\w])(?:PGPASSWORD|MYSQL_PWD|SSHPASS|REDISCLI_AUTH)=(?!\s){_VALUE}",
        rf"(?<![\w/.-])sshpass\s+-p\s*{_VALUE}",
        r"(?<![\w/.-])curl\b[^\n|;&]*?\s(?:-u|--user)\s+['\"]?[^\s:'\"$]+:(?P<v>[^\s'\"@]+)",
        rf"(?<![\w/.-])(?:docker|podman|helm)\s+(?:registry\s+)?login\b[^\n|;&]*?\s-p\s+{_VALUE}",
        rf"(?<![\w/.-])echo\s+{_VALUE}\s*\|\s*sudo\s+-S\b",
        r"Authorization:\s*(?:Bearer|Basic|token)\s+(?P<v>[^\s'\"\\]+)",
    )
)
_SECRET_SET = re.compile(
    r"(?mi)^[ \t]*(?:export[ \t]+|readonly[ \t]+|local[ \t]+|declare[ \t]+(?:-\w+[ \t]+)*)?"
    r"(?P<name>[A-Za-z_]\w*?(?:PASSWORD|PASSWD|PASS|SECRET|TOKEN|API_?KEY|ACCESS_?KEY"
    r"|PRIVATE_?KEY|AUTH_?KEY)[A-Za-z0-9_]*)=(?P<v>'[^'\n]*'|\"[^\"\n]*\"|[^\s;#`]+)"
)
_CLIENT_PASSWORD = re.compile(r"PGPASSWORD|MYSQL_PWD|SSHPASS|REDISCLI_AUTH")
_NOT_A_SECRET = re.compile(
    r"(?i)(?:_FILE|_PATH|_DIR|_URL|_URI|_NAME|_ENV|_VAR|_HEADER|_LENGTH|_LEN|_TYPE|_ID|_FIELD"
    r"|_PROMPT|_REGEX|_PATTERN|_COUNT|_HOST|_PORT|_USER|_USERNAME|_KEY_?ID)$|BYPASS|PASSTHRU"
    r"|PASSTHROUGH|COMPASS|^PASS$"
)


def _literal(value: str, shortest: int = 4) -> bool:
    """A value written out in the script: not a variable, a command, an option or a stand-in."""
    text = value.strip().strip("'\"")
    if len(text) < shortest or text[0] in "-<{~/." or "$" in text or "`" in text:
        return False
    if text.lower() in ("true", "false", "yes", "no", "none", "null", "prompt", "stdin"):
        return False
    return not is_placeholder(text) and not ("://" in text and "@" not in text)


def _passwords(src: Source) -> Iterator[Found]:
    for rx in _PASSWORD_ARGS:
        for m in rx.finditer(src.clean):
            said = _MESSAGE.match(_line(src, m.start())) and "sudo" not in m.group(0)
            if not said and _literal(m.group("v")):
                yield src.found("own-sh-password", m.start("v"))


def _secrets(src: Source) -> Iterator[Found]:
    for m in _SECRET_SET.finditer(src.clean):
        value = m.group("v").strip("'\"")
        if _NOT_A_SECRET.search(m.group("name")) or (value.isdigit() and len(value) < 8):
            continue
        if _CLIENT_PASSWORD.fullmatch(m.group("name")):  # own-sh-password's case
            continue
        if " " in value.strip() or re.match(r"[&?][\w-]+=|[a-z_]{2,30}=[^=]", value):
            continue  # "30 minutes", "&enable_token=yes": a setting or a URL part, not a key
        if src.is_code(m.start("name")) and _literal(value, shortest=6):
            yield src.found("own-sh-secret", m.start("name"))


# --- rm -r on a path from a variable ------------------------------------------------------------
# bash(1) "Word Splitting" and "Parameter Expansion": an empty $DIR makes "$DIR/" the root folder,
# an unquoted $DIR with a space in it is split into several paths. ${DIR:?} stops the script
# instead, and so does a check with [ -n "$DIR" ] or set -u for a variable the script never sets.

_RM = re.compile(r"(?<![\w/.-])rm\s+(?P<flags>(?:-{1,2}[A-Za-z][\w-]*\s+)+)(?P<args>[^\n;&|]+)")
_WORD = re.compile(r"\"[^\"]*\"\S*|'[^']*'\S*|\S+")
_LEADS = re.compile(
    r"^(?P<q>\"?)\$(?:\{(?P<b>[A-Za-z_]\w*|[1-9])(?P<op>[^}]*)\}|(?P<n>[A-Za-z_]\w*|[1-9]))"
)
_ALWAYS_SET = {"HOME", "PWD", "OLDPWD"}
_NOUNSET = re.compile(r"(?m)^\s*set\s+(?:-\w*u\w*\b|-o\s+nounset\b)")


def _guarded(src: Source, name: str) -> bool:
    n = re.escape(name)
    if re.search(rf"\$\{{{n}:[?]|(?:\[\[?|test)\s+(?:!\s+)?-[nzd]\s+\"?\$\{{?{n}\b", src.clean):
        return True
    sets = re.findall(
        rf"(?m)^[ \t]*(?:export[ \t]+|local[ \t]+|readonly[ \t]+)?{n}=(\S*)", src.clean
    )
    fixed = [
        v
        for v in sets
        if re.match(r"\$\((?:mktemp|pwd|dirname)\b", v.lstrip("'\""))
        or (v.strip("'\"") and "$" not in v and "`" not in v)
        # "$ROOT/$APP": the text between the variables makes it never empty
        or ("$(" not in v and "`" not in v and _EXPANSION.sub("", v.strip("'\"")).strip())
    ]
    return bool(sets) and len(fixed) == len(sets)


_EXPANSION = re.compile(r"\$\{[^}]*\}|\$\((?:[^()]|\([^()]*\))*\)|\$\w+|\$.|`[^`]*`")


def _rm(src: Source) -> Iterator[Found]:
    nounset = bool(_NOUNSET.search(src.clean))
    for m in _RM.finditer(src.bare):
        flags = m.group("flags")
        if not src.is_code(m.start()) or not re.search(r"-[a-zA-Z]*[rR]|--recursive", flags):
            continue
        a, b = m.span("args")
        for word in _WORD.findall(src.clean[a:b]):
            lead = _LEADS.match(word)
            if lead is None:
                continue
            name = lead.group("b") or lead.group("n")
            rest = word[lead.end() :]
            quoted = bool(lead.group("q"))
            if name in _ALWAYS_SET or (lead.group("op") or "").startswith((":?", "?", ":-", "-")):
                continue
            root = rest.lstrip('"').startswith("/")
            if root and len(re.findall(r"/[^/\s\"$*?]+", rest.split("$")[0])) >= 2:
                root = False  # "$ROOT/data/app/": empty, it is still a folder two levels down
            split = not quoted and not rest
            if not (root or split) or _guarded(src, name):
                continue
            if (
                root
                and nounset
                and not name.isdigit()
                and not re.search(
                    rf"(?m)^[ \t]*(?:export[ \t]+|local[ \t]+)?{re.escape(name)}=", src.clean
                )
            ):
                continue
            yield src.found("own-sh-rm", m.start())
            break


_CHECKS: tuple[Check, ...] = (_pipe, _eval, _sql, _tls, _passwords, _secrets, _rm)


def _read(check: Check) -> Check:
    def run(src: Source) -> Iterable[Found]:
        return () if left_alone(src.rel) else islice(check(src), MAX_PLACES)

    return run


_WORDS = (
    r"(?i)curl|wget|eval|\b(?:ba|z|da|k)?sh\b|mysql|psql|sqlite3|mariadb|ssl|stricthostkey"
    r"|trusted-host|pass|secret|token|key|auth|\brm\s"
)
MODULE = Module(checks={"shell": tuple(_read(c) for c in _CHECKS)}, words={"shell": _WORDS})
