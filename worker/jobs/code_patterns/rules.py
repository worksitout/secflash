"""Which tool rules the code pattern scan keeps, the category each one files under, and how serious
it is at most (rating.py raises a traced path into SQL, a shell, code run or a template to
critical). Anything not listed here is not run (Bandit -t, gosec -include) or is dropped
(ESLint, Opengrep, our own line rules). Categories map one to one to SF-SEC-704..711, 716, 717
(core/codes/repo_code.py), 735..742 (core/codes/repo_patterns.py) and 760..763
(core/codes/repo_switches.py), 793 and 794 (core/codes/repo_served.py). Our own line rules'
table is in rules_own.py.
Uses: core.findings, .rule_kinds, .rules_own, .rules_c_shell_perl, .rules_sol_vb_fs_clj_apex,
.rules_cr_r, .rules_go, .rules_jvm_og.
Used by: worker.jobs.code_patterns.
"""

from dataclasses import dataclass

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import SHELL_OPTION, TLS_OPTION, Rule
from worker.jobs.code_patterns.rules_c_shell_perl import C_FLOWS
from worker.jobs.code_patterns.rules_cr_r import CR_R_FLOWS
from worker.jobs.code_patterns.rules_go import GO_FLOW_RULES
from worker.jobs.code_patterns.rules_jvm_og import JVM_FLOWS
from worker.jobs.code_patterns.rules_own import OWN
from worker.jobs.code_patterns.rules_sol_vb_fs_clj_apex import MORE_FLOWS

MEDIUM, INFO = Severity.medium, Severity.info


@dataclass(frozen=True)
class Category:
    title: str  # "SQL built from strings in app/db.py:7"
    fix: str


CATEGORIES: dict[str, Category] = {
    "sql": Category(
        "SQL built from strings",
        "Pass values as query parameters (placeholders like ? or $1, or your ORM's filters) "
        "instead of pasting them into the SQL text.",
    ),
    "exec": Category(
        "Code run from a string or unsafe loading",
        "Don't run text as code (eval, exec, new Function) and don't load pickle or full YAML "
        "from anything a visitor can influence. Parse data with JSON or yaml.safe_load instead.",
    ),
    "shell": Category(
        "Shell command built from input",
        "Run the program directly with a list of arguments (no shell), and never paste a value "
        "into a command string.",
    ),
    "crypto": Category(
        "Weak hashing or encryption",
        "Use SHA-256 or better for integrity, bcrypt/argon2 for passwords, and AES-GCM or "
        "ChaCha20-Poly1305 for encryption. Mark non-security MD5/SHA-1 uses as such.",
    ),
    "tls": Category(
        "Certificate checks turned off",
        "Turn certificate checking back on. For a private CA, give the client that CA's "
        "certificate instead of switching checks off.",
    ),
    "password": Category(
        "Password written in the code",
        "Move the value to an environment variable or secret manager and rotate it if it was "
        "ever real.",
    ),
    "xss": Category(
        "HTML output not escaped",
        "Let the template engine escape values (autoescape on), and only mark text as safe "
        "HTML after sanitizing it.",
    ),
    "ssrf": Category(
        "Outgoing request to an address from input",
        "Don't let a visitor choose where the server connects. Check the host against a list of "
        "allowed hosts, or look the address up on the server from an id the visitor sends.",
    ),
    "path": Category(
        "File path built from input",
        "Keep only the file name (basename, secure_filename), or resolve the full path and check "
        "it is still inside the folder you meant.",
    ),
    "template": Category(
        "Template built from input",
        "Keep templates in your own files and pass the visitor's text in as a value, never as "
        "the template itself.",
    ),
    "xxe": Category(
        "XML parser loads outside entities",
        "Leave entity loading off (the default in current parsers): remove the switch that "
        "turns it on, or use a parser made for untrusted XML.",
    ),
    "nosql": Category(
        "Database query object built from input",
        "Turn each value into text or a number before it goes into the query, and never build "
        "a $where string from input.",
    ),
    "jwt": Category(
        "Sign-in token checks switched off or weak",
        "Check every token's signature with one fixed algorithm and a long random secret "
        "that comes from the environment, not from the code.",
    ),
    "csrf": Category(
        "Cross-site request check switched off",
        "Turn the CSRF check back on for every page that changes data, and leave out only "
        "endpoints that check a signature or token of their own.",
    ),
    "massassign": Category(
        "Every field of a record writable from a request",
        "List the fields a visitor may set (permit, fillable, a form's fields, picked keys) "
        "and write only those.",
    ),
    "archive": Category(
        "Archive unpacked without checking its file names",
        "Before writing an entry, resolve its full path and check it is still inside the "
        "folder you unpack into; refuse the archive otherwise.",
    ),
    "redirect": Category(
        "Redirect to an address from input",
        "Redirect only to your own paths, or check the address against a list of allowed "
        "hosts first.",
    ),
    "random": Category(
        "Guessable random numbers used for a secret",
        "Make tokens, passwords and keys with the language's secure generator "
        "(RandomNumberGenerator in .NET, OsRng or rand::rng() in Rust, the secrets module in "
        "Python, random_bytes() in PHP), never with a fast one made for games and tests.",
    ),
    "cookie": Category(
        "Cookie protections switched off",
        "Leave HttpOnly and Secure on for every cookie that signs someone in or holds their "
        "session.",
    ),
    "cors": Category(
        "Any website may call the app as the signed-in visitor",
        "List the sites that may call the app with cookies (WithOrigins in .NET, a list of "
        "origins in Rust's CORS layers) instead of allowing every site, and answer with plain "
        "JSON instead of JSONP.",
    ),
    "debug": Category(
        "Developer error page left on",
        "Show the detailed error page only in development, and a plain error page everywhere else.",
    ),
    "listing": Category(
        "Folder contents listed to visitors",
        "Remove the file list and serve only the files meant to be public; move private files "
        "out of the served folder.",
    ),
    "upload": Category(
        "Uploads stored without a check of their type",
        "Check the file's ending against a short list, save it under a name the app makes, and "
        "keep uploads in a folder the web server does not run or serve as pages.",
    ),
    # Solidity smart contracts (own_solidity.py; SF-SEC-770 to 773).
    "reentrancy": Category(
        "Contract sends money before updating its records",
        "Update balances and state first and send the money last, and add a reentrancy guard "
        "(OpenZeppelin's nonReentrant) to every function that sends money.",
    ),
    "contract_access": Category(
        "Contract function anyone can call moves money or takes control",
        "Limit the function to the owner or a role (onlyOwner, AccessControl) or check "
        "msg.sender in it, and never decide who is calling with tx.origin.",
    ),
    "unchecked_call": Category(
        "Contract ignores a failed payment or call",
        "Keep what call and send return and stop when it is false: require(ok).",
    ),
    "overflow": Category(
        "Contract arithmetic can wrap around",
        "Compile with Solidity 0.8 or newer, which stops on overflow, or use SafeMath for every "
        "sum on money and counts.",
    ),
    # Salesforce Apex (own_apex.py; SF-SEC-774).
    "sharing": Category(
        "Salesforce records read or changed without the user's access rules",
        "Declare classes that answer requests with sharing, run queries WITH USER_MODE and pass "
        "records through Security.stripInaccessible before saving or returning them.",
    ),
    "other": Category(
        "Risky code pattern",
        "See the rule named in the evidence for what it looks for and how to fix it.",
    ),
}


# Bandit (Python). Left out on purpose: B101 assert, B104 bind all, B108 tmp dirs, B110/B112
# try-except, B113 timeouts, B311 random, B4xx imports (the calls are flagged instead), B603/
# B606/B607 subprocess without a shell, B310 urlopen and the XML parsers (safe by default now).
BANDIT: dict[str, Rule] = {
    "B608": Rule("sql", MEDIUM, "SQL text built with string formatting"),
    "B610": Rule("sql", MEDIUM, "Django QuerySet.extra() with raw SQL"),
    "B611": Rule("sql", MEDIUM, "Django RawSQL"),
    "B102": Rule("exec", MEDIUM, "exec() runs a string as Python"),
    "B307": Rule("exec", MEDIUM, "eval() runs a string as Python"),
    "B301": Rule("exec", MEDIUM, "pickle can run code while loading"),
    "B302": Rule("exec", MEDIUM, "marshal loading of untrusted data"),
    "B506": Rule("exec", MEDIUM, "yaml.load without SafeLoader can build any object"),
    "B614": Rule("exec", MEDIUM, "torch.load can run code from the file"),
    "B612": Rule("exec", MEDIUM, "logging.config.listen() accepts code over the network"),
    "B601": Rule("shell", MEDIUM, "Paramiko exec_command runs a shell command"),
    "B602": Rule("shell", MEDIUM, "subprocess with shell=True"),
    "B604": Rule("shell", MEDIUM, "A function called with shell=True"),
    "B605": Rule("shell", MEDIUM, "os.system / os.popen runs a shell"),
    "B609": Rule("shell", MEDIUM, "Wildcard in a shell command"),
    "B303": Rule("crypto", INFO, "MD5 or SHA-1 hash"),
    "B324": Rule("crypto", INFO, "hashlib MD5/SHA-1 not marked usedforsecurity=False"),
    "B304": Rule("crypto", MEDIUM, "Broken cipher (DES, RC4, Blowfish...)"),
    "B305": Rule("crypto", MEDIUM, "ECB cipher mode"),
    "B413": Rule("crypto", MEDIUM, "pyCrypto (unmaintained, known holes)"),
    "B505": Rule("crypto", MEDIUM, "Key too short"),
    "B501": Rule("tls", MEDIUM, "requests with verify=False"),
    "B502": Rule("tls", MEDIUM, "Old SSL/TLS version"),
    "B503": Rule("tls", MEDIUM, "Old SSL/TLS version as a default"),
    "B504": Rule("tls", INFO, "ssl.wrap_socket without a version"),
    "B323": Rule("tls", MEDIUM, "Unverified SSL context"),
    "B507": Rule("tls", MEDIUM, "SSH host key not checked"),
    "B105": Rule("password", INFO, "Password-like string in the code"),
    "B106": Rule("password", INFO, "Password-like argument in the code"),
    "B107": Rule("password", INFO, "Password-like default argument"),
    "B701": Rule("xss", MEDIUM, "Jinja2 with autoescape off"),
    "B702": Rule("xss", INFO, "Mako templates (no escaping by default)"),
    "B703": Rule("xss", MEDIUM, "Django mark_safe on a value"),
    "B308": Rule("xss", MEDIUM, "mark_safe on a value"),
    "B704": Rule("xss", MEDIUM, "markupsafe.Markup on a value"),
    "B201": Rule("other", MEDIUM, "Flask debug mode on (runs code from the browser)"),
    "B202": Rule("archive", MEDIUM, "tarfile.extractall without a filter (path traversal)"),
    "B613": Rule("other", MEDIUM, "Hidden bidirectional characters (Trojan Source)"),
}

# gosec (Go). Left out: G102-G104, G107, G109-G115, G117-G125 (mostly robustness, not security
# holes, or noisy), G3xx file permissions and paths (G305 kept), G404 rand, G5xx import
# blocklists (the calls are flagged by G401/G405), G6xx, G706 log injection.
GOSEC: dict[str, Rule] = {
    "G201": Rule("sql", MEDIUM, "SQL built with fmt.Sprintf"),
    "G202": Rule("sql", MEDIUM, "SQL built with string concatenation"),
    "G701": Rule("sql", MEDIUM, "Request data reaches a SQL query"),
    "G204": Rule("shell", MEDIUM, "Command run with a variable"),
    "G702": Rule("shell", MEDIUM, "Request data reaches a command"),
    "G708": Rule("template", MEDIUM, "Request data reaches a template as code"),
    "G709": Rule("exec", MEDIUM, "Request data is deserialized"),
    "G401": Rule("crypto", INFO, "MD5 or SHA-1"),
    "G403": Rule("crypto", MEDIUM, "RSA key shorter than 2048 bits"),
    "G405": Rule("crypto", MEDIUM, "DES or RC4"),
    "G406": Rule("crypto", INFO, "MD4 or RIPEMD-160"),
    "G407": Rule("crypto", MEDIUM, "Hardcoded IV or nonce"),
    "G402": Rule("tls", MEDIUM, "Weak TLS settings (InsecureSkipVerify or old versions)"),
    "G106": Rule("tls", MEDIUM, "ssh.InsecureIgnoreHostKey"),
    "G408": Rule("tls", MEDIUM, "SSH public key callback misuse (login bypass)"),
    "G101": Rule("password", INFO, "Credential-like value in the code"),
    "G203": Rule("xss", MEDIUM, "template.HTML/JS/URL on a value"),
    "G705": Rule("xss", MEDIUM, "Request data written into HTML"),
    "G108": Rule("other", MEDIUM, "pprof debug endpoints exposed"),
    "G116": Rule("other", MEDIUM, "Hidden bidirectional characters (Trojan Source)"),
    "G305": Rule("archive", MEDIUM, "Zip/tar extraction without a path check"),
    "G703": Rule("path", MEDIUM, "Request data reaches a file path"),
    "G704": Rule("ssrf", MEDIUM, "Request data reaches an outgoing URL (SSRF)"),
    "G707": Rule("other", MEDIUM, "Request data reaches an email header"),
    "G710": Rule("redirect", MEDIUM, "Request data reaches a redirect"),
}

# ESLint (JavaScript/TypeScript): our own sf/* rules and a few from eslint-plugin-security
# (infra/code-patterns/eslint/run-eslint.mjs). Left out: detect-object-injection,
# detect-non-literal-fs-filename/-regexp/-require, detect-possible-timing-attacks (noisy).
ESLINT: dict[str, Rule] = {
    "sf/sql-concat-call": Rule("sql", MEDIUM, "SQL text with values pasted in, sent to a query"),
    "sf/sql-concat": Rule("sql", INFO, "SQL text with values pasted in"),
    "security/detect-eval-with-expression": Rule("exec", MEDIUM, "eval() of a value"),
    "sf/dynamic-code": Rule("exec", MEDIUM, "new Function / vm / timer code from a string"),
    "security/detect-child-process": Rule("shell", MEDIUM, "child_process.exec with a value"),
    "sf/shell-command": Rule("shell", MEDIUM, "Shell command string built from values"),
    "sf/weak-hash": Rule("crypto", INFO, "MD5 or SHA-1 hash (not an HMAC)"),
    "sf/weak-cipher": Rule("crypto", MEDIUM, "Broken cipher or ECB mode"),
    "security/detect-pseudoRandomBytes": Rule("crypto", INFO, "crypto.pseudoRandomBytes"),
    "sf/tls-off": Rule("tls", MEDIUM, "Certificate checks turned off"),
    "sf/tls-off-option": Rule("tls", INFO, TLS_OPTION),
    # Also Vue's v-html and Svelte's {@html} with a value (sfc.mjs).
    "sf/html-from-values": Rule("xss", INFO, "HTML set from a value (innerHTML and similar)"),
    "security/detect-disable-mustache-escape": Rule("xss", MEDIUM, "Template escaping off"),
    # A repeated part that matches one text in two ways, with something after it that can fail
    # (slow-regex.mjs). detect-unsafe-regex only speaks for a regex that check couldn't read.
    "sf/slow-regex": Rule(
        "other", MEDIUM, "Regex that some input can hold up for a very long time"
    ),
    "security/detect-unsafe-regex": Rule("other", INFO, "Regex that can hang on some input"),
    "security/detect-bidi-characters": Rule("other", MEDIUM, "Hidden bidirectional characters"),
    # The same characters inside a regex: code that strips or finds them (run-eslint.mjs).
    "sf/bidi-in-regex": Rule("other", INFO, "Bidirectional characters inside a regex"),
    "security/detect-no-csrf-before-method-override": Rule(
        "other", MEDIUM, "methodOverride after the CSRF check"
    ),
}

# The flows every one of Ruby, PHP, Elixir and C# has a rule for (sf-rb-*, sf-php-*, sf-ex-*,
# sf-cs-*).
_SHARED_FLOWS: dict[str, Rule] = {
    "sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "shell": Rule("shell", MEDIUM, "Request data followed into a shell command"),
    "code": Rule("exec", MEDIUM, "Request data followed into a call that runs it as code"),
    "deserialize": Rule("exec", MEDIUM, "Request data followed into an unsafe loader"),
    "ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "xss": Rule("xss", MEDIUM, "Request data followed into an HTML response"),
    "redirect": Rule("redirect", MEDIUM, "Request data followed into the address of a redirect"),
}

# Rust has no rule for code run from text or for an unsafe loader: serde builds plain data.
RUST_FLOWS = ("sql", "shell", "ssrf", "path", "xss", "redirect")
# Dart neither: jsonDecode builds plain data and there is no eval.
DART_FLOWS = RUST_FLOWS
# Scala adds unsafe loaders (Java serialization, XStream); code run from text is rare there.
SCALA_FLOWS = (*RUST_FLOWS, "deserialize")
# Lua adds code run from text (load, loadstring, dofile, a Redis script); it has no loader that
# builds classes.
LUA_FLOWS = (*RUST_FLOWS, "code")
# Swift servers (Vapor, Hummingbird) have the same six: Codable builds plain data, and no eval.
SWIFT_FLOWS = RUST_FLOWS

# Opengrep: our own taint rules (infra/code-patterns/opengrep, one file per rule). Each follows
# request data to a dangerous call, in its own file or another, so `what` says so. Medium like
# the rest: a path through the code is stronger than a pattern, but still not proof it can be
# reached. A traced path into SQL, a shell, code run or a template in production code is the
# exception: rating.py makes it critical.
OPENGREP: dict[str, Rule] = {
    "sf-js-sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "sf-py-sql": Rule("sql", MEDIUM, "Request data followed into SQL text"),
    "sf-js-shell": Rule("shell", MEDIUM, "Request data followed into a shell command"),
    "sf-py-shell": Rule("shell", MEDIUM, "Request data followed into a shell command"),
    "sf-js-ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "sf-py-ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "sf-js-path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "sf-py-path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "sf-js-xss": Rule("xss", MEDIUM, "Request data followed into an HTML response"),
    "sf-py-xss": Rule("xss", MEDIUM, "Request data followed into an HTML response"),
    "sf-js-deserialize": Rule("exec", MEDIUM, "Request data followed into an unsafe loader"),
    "sf-py-deserialize": Rule("exec", MEDIUM, "Request data followed into an unsafe loader"),
    **{
        f"sf-{lang}-{flow}": rule
        for lang in ("rb", "php", "ex", "cs")
        for flow, rule in _SHARED_FLOWS.items()
    },
    **{f"sf-rs-{flow}": _SHARED_FLOWS[flow] for flow in RUST_FLOWS},
    **{f"sf-dart-{flow}": _SHARED_FLOWS[flow] for flow in DART_FLOWS},
    **{f"sf-scala-{flow}": _SHARED_FLOWS[flow] for flow in SCALA_FLOWS},
    **{f"sf-lua-{flow}": _SHARED_FLOWS[flow] for flow in LUA_FLOWS},
    **{f"sf-swift-{flow}": _SHARED_FLOWS[flow] for flow in SWIFT_FLOWS},
    # C and C++: SQL, shell, file paths and outgoing URLs (rules_c_shell_perl.py).
    **C_FLOWS,
    # VB.NET, Clojure and Apex (rules_sol_vb_fs_clj_apex.py).
    **MORE_FLOWS,
    # Crystal and R (rules_cr_r.py).
    **CR_R_FLOWS,
    # Go (rules_go.py).
    **GO_FLOW_RULES,
    # Java and Kotlin (rules_jvm_og.py).
    **JVM_FLOWS,
    # C#: also a loader made for a type the request names (new XmlSerializer(Type.GetType(x))).
    "sf-cs-deserialize": Rule(
        "exec", MEDIUM, "Request data followed into an unsafe loader, or into the type it builds"
    ),
    "sf-rb-massassign": Rule(
        "massassign", MEDIUM, "Request data written to a model with every field allowed (permit!)"
    ),
    "sf-php-include": Rule(
        "exec", MEDIUM, "Request data followed into the name of a file that is run as code"
    ),
    "sf-php-extract": Rule(
        "other", MEDIUM, "Request data turned into variables that can overwrite the code's own"
    ),
    "sf-ex-atom": Rule("other", MEDIUM, "Request data turned into atoms, which are never freed"),
}

TOOLS: dict[str, dict[str, Rule]] = {
    "bandit": BANDIT,
    "gosec": GOSEC,
    "eslint": ESLINT,
    "opengrep": OPENGREP,
    "sfrules": OWN,
}

# Names refine.py gives a Bandit or gosec hit that sits behind one of the app's own settings (an
# `if` on ignore_tls, SHELL_ENABLED): true, but the operator chose it, so info. Never run as tool
# rules, which is why they are not in TOOLS.
REFINED: dict[str, dict[str, Rule]] = {
    "bandit": {
        **{
            f"{rule}-option": Rule("shell", INFO, SHELL_OPTION) for rule in ("B602", "B604", "B605")
        },
        **{f"{rule}-option": Rule("tls", INFO, TLS_OPTION) for rule in ("B501", "B323", "B507")},
    },
    "gosec": {"G402-option": Rule("tls", INFO, TLS_OPTION)},
}


def rule_of(tool: str, rule: str) -> Rule | None:
    """The rule a hit files under, or None for one we don't keep."""
    return TOOLS[tool].get(rule) or REFINED.get(tool, {}).get(rule)
