"""SecFlash's own line rules (worker/jobs/code_patterns/own*.py) as the code pattern scan files
them: the category each one files under, how serious it is at most and the line that says what
it found. Split out of rules.py, which holds the other tools' tables and the categories.
Uses: core.findings, .rule_kinds, .rules_c_shell_perl,
.rules_swift_eex_groovy_ps, .rules_scala_groovy. Used by: worker.jobs.code_patterns.rules.
"""

from core.findings import Severity
from worker.jobs.code_patterns.rule_kinds import COOKIE_KEY, COOKIE_KEY_FIX, TLS_OPTION, Rule
from worker.jobs.code_patterns.rules_c_shell_perl import C_SHELL_PERL_OWN
from worker.jobs.code_patterns.rules_scala_groovy import SCALA_GROOVY_OWN
from worker.jobs.code_patterns.rules_sol_vb_fs_clj_apex import MORE_OWN
from worker.jobs.code_patterns.rules_swift_eex_groovy_ps import SWIFT_EEX_GROOVY_PS_OWN

MEDIUM, INFO = Severity.medium, Severity.info

_FOUR = ("py", "js", "rb", "php")
_ALL_FIELDS = "Request data written to a record with no list of allowed fields"
_ZIP_SLIP = "Archive entries written to disk under their own names, unchecked"
_JELLY_FIX = (
    "Start every Jelly view with <?jelly escape-by-default='true'?>, use ${...} instead of "
    "<j:out>, text() instead of raw() in Groovy views, and app.markupFormatter.translate(...) "
    "for text that may hold markup."
)

# Our own line rules (worker/jobs/code_patterns/own*.py): what none of the tools above has a rule
# for, read from the text of Python, JS/TS, Ruby, PHP, Java, Kotlin, C# and Rust files and of ERB,
# Haml, Slim, Blade, Twig and Razor views.
# Medium at most, like the rest (and like them, raised by rating.py when a followed value has a
# flow into SQL, a shell, code run or a template).
OWN: dict[str, Rule] = {
    **{
        f"own-{lang}-template": Rule("template", MEDIUM, "Request data used as the template itself")
        for lang in ("py", "js", "php")
    },
    **{
        f"own-{lang}-xxe": Rule("xxe", MEDIUM, "XML parser set to load outside entities")
        for lang in _FOUR
    },
    **{
        f"own-{lang}-nosql": Rule(
            "nosql", MEDIUM, "Request data placed in a MongoDB query or $where text as it came"
        )
        for lang in ("py", "js")
    },
    **{
        f"own-{lang}-jwt-noverify": Rule(
            "jwt", MEDIUM, "Sign-in token read without checking its signature"
        )
        for lang in ("py", "js", "rb")
    },
    **{
        f"own-{lang}-jwt-none": Rule(
            "jwt", MEDIUM, 'Sign-in tokens with the algorithm "none" (no signature) accepted'
        )
        for lang in _FOUR
    },
    **{
        f"own-{lang}-jwt-secret": Rule(
            "jwt", MEDIUM, "Short signing secret for sign-in tokens written in the code"
        )
        for lang in _FOUR
    },
    "own-js-jwt-header": Rule(
        "jwt", MEDIUM, "Sign-in token checked with a key or an algorithm the token itself names"
    ),
    # The secret that signs session cookies (Flask's and Django's SECRET_KEY, express-session,
    # cookie-session, cookie-parser), short and in the code: a key in the code (SF-SEC-709),
    # like Rust's own-rs-cookie-key. One a token is signed with too stays own-py-jwt-secret.
    **{
        f"own-{lang}-cookie-key": Rule("password", MEDIUM, COOKIE_KEY, COOKIE_KEY_FIX)
        for lang in ("py", "js")
    },
    "own-py-sql": Rule(
        "sql", MEDIUM, "SQL text filled with a value the function was handed, then run"
    ),
    "own-rb-csrf": Rule("csrf", MEDIUM, "Rails forgery check skipped or weakened in a controller"),
    "own-rb-csrf-unset": Rule(
        "csrf", MEDIUM, "Rails forgery check never switched on (no protect_from_forgery)"
    ),
    "own-rb-csrf-null": Rule(
        "csrf", INFO, "Rails forgery check empties the session instead of refusing (null_session)"
    ),
    "own-py-csrf-exempt": Rule("csrf", MEDIUM, "csrf_exempt on a view that changes data"),
    "own-py-csrf-off": Rule("csrf", MEDIUM, "CSRF middleware or setting switched off"),
    "own-php-csrf": Rule("csrf", MEDIUM, "Routes left out of Laravel's CSRF check"),
    "own-php-csrf-off": Rule("csrf", MEDIUM, "Symfony's csrf_protection set to false"),
    "own-rb-massassign": Rule("massassign", MEDIUM, _ALL_FIELDS),
    "own-rb-massassign-raw": Rule(
        "massassign", INFO, "Request data passed to a record unlisted (Rails refuses it by default)"
    ),
    "own-php-massassign": Rule("massassign", MEDIUM, _ALL_FIELDS),
    "own-php-massassign-fillable": Rule(
        "massassign", INFO, "All request fields passed to a model (its fillable list decides)"
    ),
    "own-php-unguarded": Rule("massassign", INFO, "Model with no guarded fields ($guarded = [])"),
    "own-py-massassign": Rule("massassign", MEDIUM, _ALL_FIELDS),
    "own-py-allfields": Rule(
        "massassign", INFO, 'Form or serializer that accepts every model field ("__all__")'
    ),
    "own-js-massassign": Rule("massassign", MEDIUM, _ALL_FIELDS),
    "own-php-xss": Rule("xss", MEDIUM, "Request data put into HTML without escaping"),
    "own-php-xss-value": Rule(
        "xss", INFO, "A stored value from the database put into HTML without escaping"
    ),
    "own-php-weak-id": Rule(
        "other", MEDIUM, "Session cookie set to a value that can be guessed (the time, a counter)"
    ),
    "own-rb-xss": Rule("xss", MEDIUM, "Request data marked as safe HTML (html_safe, raw)"),
    "own-rb-xss-value": Rule(
        "xss", INFO, "A stored value printed as safe HTML in a view (html_safe, raw, <%==)"
    ),
    "own-js-redirect-weak": Rule(
        "redirect", MEDIUM, "Redirect address checked only for holding an allowed one"
    ),
    "own-js-trust": Rule("xss", INFO, "Angular's HTML safety check bypassed for a value"),
    **{
        f"own-{lang}-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password")
        for lang in _FOUR
    },
    **{f"own-{lang}-zipslip": Rule("archive", MEDIUM, _ZIP_SLIP) for lang in ("py", "js", "rb")},
    "own-php-unzip": Rule("archive", MEDIUM, "Uploaded archive unpacked without checking it"),
    "own-py-unzip": Rule("archive", INFO, "Uploaded zip unpacked without checking it"),
    **{
        f"own-{lang}-redirect": Rule(
            "redirect", MEDIUM, "Request data followed into the address of a redirect"
        )
        for lang in ("py", "js")
    },
    # Java and Kotlin server code (own_jvm.py): no other tool here reads these two.
    "own-java-sql": Rule("sql", MEDIUM, "SQL text joined with a value, then run"),
    "own-java-shell": Rule("shell", MEDIUM, "Request data followed into a command"),
    "own-java-deserialize": Rule(
        "exec", MEDIUM, "Request data followed into a loader that can build any object"
    ),
    "own-java-ssrf": Rule("ssrf", MEDIUM, "Request data followed into an outgoing URL"),
    "own-java-path": Rule("path", MEDIUM, "Request data followed into a file path"),
    "own-java-xss": Rule("xss", MEDIUM, "Request data written into the response unescaped"),
    "own-java-redirect": Rule(
        "redirect", MEDIUM, "Request data followed into the address of a redirect"
    ),
    "own-java-zipslip": Rule("archive", MEDIUM, _ZIP_SLIP),
    # Salesforce Lightning Web Components (own_lwc.py).
    "own-js-lwc-xss": Rule(
        "xss",
        MEDIUM,
        "Value from outside a Lightning component written into the page as HTML (innerHTML)",
        "Show it with the template ({value}) or textContent, which escape it; use "
        "lightning-formatted-rich-text for text that may hold markup.",
    ),
    # Jenkins' Jelly and Groovy views (own_jelly.py).
    "own-java-jelly-xss": Rule(
        "xss",
        MEDIUM,
        "Request data written into a Jenkins view without escaping",
        _JELLY_FIX,
    ),
    "own-java-jelly-xss-value": Rule(
        "xss",
        MEDIUM,
        "Value written into a Jenkins view without escaping (no escape-by-default, j:out, raw)",
        _JELLY_FIX,
    ),
    "own-java-jwt-noverify": Rule(
        "jwt", MEDIUM, "Sign-in token read with a call that also takes unsigned tokens"
    ),
    "own-java-jwt-secret": Rule(
        "jwt", MEDIUM, "Short signing secret for sign-in tokens written in the code"
    ),
    "own-java-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-java-csrf-off": Rule(
        "csrf", MEDIUM, "Spring Security's CSRF check switched off in an app with sessions"
    ),
    # C# server code (own_dotnet.py, own_dotnet_built.py) and Razor views (own_razor.py): no
    # other tool here reads them.
    "own-cs-tls-off": Rule("tls", MEDIUM, "Certificate check replaced by one that accepts any"),
    "own-cs-tls-off-option": Rule("tls", INFO, TLS_OPTION),
    "own-cs-jwt-noverify": Rule(
        "jwt", MEDIUM, "Sign-in tokens accepted without a signature (RequireSignedTokens off)"
    ),
    "own-cs-jwt-lifetime": Rule(
        "jwt", MEDIUM, "Sign-in tokens accepted after they expire (ValidateLifetime off)"
    ),
    "own-cs-jwt-secret": Rule(
        "jwt", MEDIUM, "Short signing secret for sign-in tokens written in the code"
    ),
    "own-cs-deserialize": Rule(
        "exec", MEDIUM, "Data loaded with BinaryFormatter or a loader like it, which can run code"
    ),
    "own-cs-typenames": Rule(
        "exec", MEDIUM, "Json.NET set to build whatever type the JSON names (TypeNameHandling)"
    ),
    "own-cs-xxe": Rule("xxe", MEDIUM, "XML reader set to load outside entities"),
    "own-cs-sql": Rule("sql", MEDIUM, "SQL text joined with a value, then run"),
    "own-cs-shell": Rule("shell", MEDIUM, "Command line built from a value, then started"),
    "own-cs-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-cs-weak-hash": Rule("crypto", INFO, "MD5 or SHA-1 hash"),
    "own-cs-weak-cipher": Rule("crypto", MEDIUM, "DES or RC2 encryption, or ECB mode"),
    "own-cs-random": Rule(
        "random", MEDIUM, "System.Random used to make a token, a password or a key"
    ),
    "own-cs-cookie": Rule(
        "cookie", MEDIUM, "Sign-in or session cookie made with HttpOnly or Secure switched off"
    ),
    "own-cs-cors": Rule(
        "cors", MEDIUM, "Every website allowed to call the app with the visitor's sign-in"
    ),
    "own-cs-devpage": Rule(
        "debug", MEDIUM, "Developer error page switched on outside a development check"
    ),
    "own-cs-validation-off": Rule(
        "xss", INFO, "ASP.NET's check for HTML in what a visitor sends switched off"
    ),
    "own-cs-csrf-ignore": Rule(
        "csrf", MEDIUM, "Anti-forgery check skipped on an action that changes data"
    ),
    "own-cs-xss": Rule(
        "xss", MEDIUM, "Request data printed as raw HTML in a view (Html.Raw, MarkupString)"
    ),
    "own-cs-xss-value": Rule(
        "xss", INFO, "A stored value printed as raw HTML in a view (Html.Raw, MarkupString)"
    ),
    # Rust server code (own_rust.py): the switches; Opengrep follows request data (sf-rs-*).
    "own-rs-tls-off": Rule(
        "tls", MEDIUM, "Certificate or host name checks switched off for outgoing connections"
    ),
    "own-rs-tls-off-option": Rule("tls", INFO, TLS_OPTION),
    "own-rs-jwt-noverify": Rule(
        "jwt", MEDIUM, "Sign-in tokens read without checking their signature"
    ),
    "own-rs-jwt-lifetime": Rule(
        "jwt", MEDIUM, "Sign-in tokens accepted after they expire (validate_exp off)"
    ),
    "own-rs-jwt-secret": Rule(
        "jwt", MEDIUM, "Short signing secret for sign-in tokens written in the code"
    ),
    "own-rs-cookie-key": Rule("password", MEDIUM, COOKIE_KEY, COOKIE_KEY_FIX),
    "own-rs-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-rs-weak-hash": Rule("crypto", INFO, "MD5 or SHA-1 hash"),
    "own-rs-random": Rule(
        "random", MEDIUM, "Guessable random generator used to make a token, a password or a key"
    ),
    "own-rs-cookie": Rule(
        "cookie", MEDIUM, "Sign-in or session cookie made with HttpOnly or Secure switched off"
    ),
    "own-rs-cors": Rule(
        "cors", MEDIUM, "Every website allowed to call the app with the visitor's sign-in"
    ),
    # Dart, Flutter apps and servers (own_dart.py): Opengrep follows request data (sf-dart-*).
    "own-dart-sql": Rule("sql", MEDIUM, "SQL text joined with a value, then run"),
    "own-dart-shell": Rule("shell", MEDIUM, "Command line built from a value, run through a shell"),
    "own-dart-tls-off": Rule("tls", MEDIUM, "Certificate check replaced by one that accepts any"),
    "own-dart-tls-off-option": Rule("tls", INFO, TLS_OPTION),
    "own-dart-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-dart-pwfast": Rule(
        "crypto",
        MEDIUM,
        "One round of SHA-2 used on a password (fast to guess)",
        "Hash passwords with a slow password hash (bcrypt, Argon2, or PBKDF2 with many rounds).",
    ),
    "own-dart-random": Rule(
        "random", MEDIUM, "Guessable random generator used to make a token, a password or a key"
    ),
    "own-dart-key": Rule(
        "password",
        MEDIUM,
        "Encryption key written into the code",
        "Anyone with the app or the code has the key: make it per install or per user "
        "(flutter_secure_storage, the platform keystore) or keep it on the server.",
    ),
    "own-dart-cipher": Rule(
        "crypto", MEDIUM, "AES in ECB mode, or an IV that is fixed or all zeros"
    ),
    "own-dart-hard-login": Rule(
        "password", MEDIUM, "Sign-in compared with a password written in the code"
    ),
    "own-dart-log-secret": Rule(
        "other",
        MEDIUM,
        "Password, token or key written to the log (print, debugPrint, log)",
        "Leave secrets out of print and log calls: on phones they go to the device log in "
        "release builds too. Log that the step ran, or a masked value.",
    ),
    "own-dart-zip": Rule(
        "archive", MEDIUM, "Archive entry written to the path its own name gives (zip slip)"
    ),
    # Scala server code (own_scala.py): Opengrep follows request data (sf-scala-*).
    "own-scala-sql": Rule("sql", MEDIUM, "SQL text joined with a value, then run"),
    "own-scala-shell": Rule("shell", MEDIUM, "Command line built from a value, then started"),
    "own-scala-tls-off": Rule(
        "tls", MEDIUM, "Certificate or host name check replaced by one that accepts any"
    ),
    "own-scala-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-scala-random": Rule(
        "random", MEDIUM, "Guessable random generator used to make a token, a password or a key"
    ),
    # Lua on the web (own_lua.py): Opengrep follows request data (sf-lua-*), except into a table
    # field, which a Lapis or Kong redirect is.
    "own-lua-redirect": Rule(
        "redirect", MEDIUM, "Request data followed into the address of a redirect"
    ),
    "own-lua-tls-off": Rule(
        "tls", MEDIUM, "Certificate checks switched off for outgoing connections"
    ),
    "own-lua-tls-off-option": Rule("tls", INFO, TLS_OPTION),
    "own-lua-pwhash": Rule("crypto", MEDIUM, "MD5 or SHA-1 used on a password"),
    "own-lua-random": Rule(
        "random", MEDIUM, "Guessable random generator used to make a token, a password or a key"
    ),
    # Python and JavaScript, from the accuracy pass on training apps (2026-11-18).
    "own-js-nosql-where": Rule(
        "nosql", MEDIUM, "MongoDB $where text filled with a value the function was handed"
    ),
    "own-js-code": Rule(
        "exec", MEDIUM, "Request data followed into a call that runs it as code or as a formula"
    ),
    "own-js-autoescape": Rule(
        "xss", MEDIUM, "Template engine set to put values into pages unescaped"
    ),
    "own-js-template-options": Rule(
        "template", MEDIUM, "Whole request handed to the page template as its options"
    ),
    "own-js-template-fill": Rule(
        "template",
        MEDIUM,
        "Template text filled with a value by replace() and then compiled",
        "Keep the template fixed and pass the value as a local when rendering (pug.compile(text)"
        "({ username })), so the engine escapes it instead of running it as template code.",
    ),
    **{
        f"own-{lang}-xpath": Rule(
            "other", MEDIUM, "Request data followed into the text of an XPath query"
        )
        for lang in ("py", "js")
    },
    **{
        f"own-{lang}-ldap": Rule(
            "other", MEDIUM, "Request data followed into an LDAP search filter"
        )
        for lang in ("py", "js")
    },
    # From the line-by-line score of the training apps (2026-11-20, round two). Paths across
    # files (own_repo.py, own_cross.py): a PHP include, a service a controller calls.
    "own-php-sql": Rule(
        "sql",
        MEDIUM,
        "Request data put into SQL text where escaping does not cover it, or read from the "
        "session or another file",
    ),
    "own-php-include": Rule(
        "exec", MEDIUM, "Request data followed into the name of a file that is run as code"
    ),
    "own-js-path": Rule("path", MEDIUM, "Request data followed through a method into a file path"),
    "own-js-ssrf": Rule(
        "ssrf", MEDIUM, "Request data followed through a method into an outgoing URL"
    ),
    "own-js-shell": Rule(
        "shell", MEDIUM, "Request data followed through a method into the program that is run"
    ),
    "own-js-xss-dom": Rule(
        "xss", MEDIUM, "The page's own address written into the page as HTML by its script"
    ),
    "own-js-html-prop": Rule(
        "xss", INFO, "A value put into the page as HTML through the app's own component"
    ),
    "own-py-xss": Rule(
        "xss", MEDIUM, "Request data printed in a template without escaping (|safe, autoescape off)"
    ),
    # What a server hands out by its settings (own_exposure.py).
    **{
        f"own-{lang}-cookie": Rule(
            "cookie", MEDIUM, "Sign-in or session cookie made with HttpOnly or Secure switched off"
        )
        for lang in ("js", "py")
    },
    **{
        f"own-{lang}-listing": Rule("listing", MEDIUM, "A folder's file list shown to visitors")
        for lang in ("js", "py")
    },
    **{
        f"own-{lang}-errors": Rule(
            "debug",
            MEDIUM,
            "Error details (a stack, the code's file path, a traceback) shown to visitors",
        )
        for lang in ("js", "py", "php")
    },
    "own-js-jsonp": Rule(
        "cors",
        MEDIUM,
        "Answer sent as JSONP, which any website can read with the visitor's sign-in",
    ),
    **{
        f"own-{lang}-upload": Rule(
            "upload", MEDIUM, "Upload stored under the name the browser sent, its type unchecked"
        )
        for lang in ("js", "py", "php")
    },
    "own-php-xor": Rule("crypto", MEDIUM, "Home-made XOR cipher with a key written in the code"),
    "own-php-weak-cipher": Rule("crypto", MEDIUM, "DES, RC4 or Blowfish encryption, or ECB mode"),
    **{
        f"own-{lang}-random": Rule(
            "random",
            MEDIUM,
            "Guessable random generator used to make a token, a code or a password",
        )
        for lang in ("py", "php")
    },
    "own-py-clock-token": Rule(
        "random",
        MEDIUM,
        "Token made by hashing the time and other guessable values",
        "Make the token with secrets.token_urlsafe(32) and store which account it is for: a hash "
        "of the time and an email can be made again by anyone who knows them.",
    ),
    **{
        f"own-{lang}-csp": Rule(
            "xss",
            INFO,
            "Content-Security-Policy that lets inline scripts run (unsafe-inline, or a nonce "
            "written in the code)",
        )
        for lang in ("js", "py", "php")
    },
    # A regex that request data can hold up (own_redos.py), as sf/slow-regex is for JavaScript.
    **{
        f"own-{lang}-redos": Rule(
            "other",
            MEDIUM,
            "Regex that some input can hold up for a very long time",
            "Rewrite the regex so no repeated part can match the same text in two ways (no "
            "repeat inside a repeat), cap the input's length before matching, or use a regex "
            "engine without backtracking (re2).",
        )
        for lang in ("py", "rb")
    },
    **{
        f"own-{lang}-redos-nested": Rule(
            "other",
            INFO,
            "Regex with a repeat inside a repeat, matched against request data",
            "Cap the input's length before matching, and write the regex without a repeat "
            "inside a repeat where you can.",
        )
        for lang in ("py", "rb")
    },
    # Settings files (own_settings.py): a committed .env, nginx and Apache.
    "own-env-secret": Rule(
        "password",
        MEDIUM,
        "Short password or secret in a committed .env file",
        "Take the .env file out of the repository (list it in .gitignore), set the value where "
        "the app runs, and replace it with a long random one.",
    ),
    "own-env-secret-dev": Rule(
        "password",
        INFO,
        "Short password or secret in a committed .env file for development or tests",
        "If the same value is used anywhere the app runs, replace it there with a long random "
        "one; keep only placeholders in a committed .env file.",
    ),
    "own-conf-listing": Rule(
        "listing", MEDIUM, "Folder listing switched on in the web server's settings"
    ),
    "own-rb-key": Rule(
        "password",
        MEDIUM,
        "Key or secret written into the app's settings",
        "Read the key from an environment variable or Rails credentials, and replace it with a "
        "new one: anyone who read the old one can decrypt or forge what it protects.",
    ),
    # C/C++, shell scripts and Perl (own_c.py, own_shell.py, own_perl.py).
    **C_SHELL_PERL_OWN,
    # Solidity, VB.NET, F# and Apex (own_solidity.py, own_vbfs.py, own_apex.py).
    **MORE_OWN,
    **SWIFT_EEX_GROOVY_PS_OWN,
    **SCALA_GROOVY_OWN,
}
