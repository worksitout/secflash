"""SF-SEC codes for the code behind the pages (700), with our preset text: the repo's own source
(risky patterns from worker.jobs.code_patterns) and its dependencies.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

REPO_CODE: list[Code] = [
    # 700 Code
    Code(
        "SF-SEC-701",
        "Dependency with known vulnerabilities",
        ("code.dependency",),
        attack=("T1190",),
        passed="No dependencies with known holes",
        sources=("code_scan",),
        preset=Preset(
            why="A package your app depends on has a published security hole. Attackers know "
            "which versions are affected.",
            steps=(
                "Update the package named in the evidence to the fixed version.",
                "Run your tests, deploy, and the next code scan closes this issue.",
            ),
            refs=(owasp_cs("Vulnerable_Dependency_Management"),),
        ),
        owasp=("A03",),
        cwe=(1395,),
    ),
    Code(
        "SF-SEC-702",
        "Secret in the code or git history",
        ("code.secret.",),
        attack=("T1552.001",),
        passed="No secrets in the code or its history",
        sources=("code_scan",),
        catch_all=True,
        preset=Preset(
            why="Anyone who can read the repo, now or later, can use this key. Deleting it in a "
            "new commit doesn't help: it stays in the git history.",
            steps=(
                "Revoke the key at the provider and create a new one first.",
                "Store the new key in an environment variable or secret manager, not in code.",
                "Optionally remove it from history (git filter-repo), but revoking is what "
                "matters.",
            ),
            refs=(owasp_cs("Secrets_Management"),),
        ),
        owasp=("A07",),
        cwe=(798,),
    ),
    Code(
        "SF-SEC-703",
        "Risky configuration in the repo",
        ("code.config.",),
        sources=("code_scan",),
        catch_all=True,
        owasp=("A02",),
    ),
    # 704-711 and 716-717: risky patterns in the repo's own source (worker.jobs.code_patterns),
    # one code per category; each finding names the tool rules behind it.
    Code(
        "SF-SEC-704",
        "SQL built from strings",
        ("code.pattern.sql",),
        passed="No SQL built from strings found in the code",
        sources=("code_scan",),
        preset=Preset(
            why="Values pasted into SQL text can change the query itself (SQL injection): a "
            "visitor's input can read, change or delete data it shouldn't.",
            steps=(
                "Open the lines linked in the evidence and find where each value comes from.",
                "Pass values as query parameters (? or $1 placeholders, or your ORM's filters) "
                "instead of pasting them into the SQL.",
                "Table or column names can't be parameters: pick them from a fixed list.",
            ),
            snippet=Snippet(
                "Python", 'cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))'
            ),
            refs=(owasp_cs("SQL_Injection_Prevention"), owasp_cs("Query_Parameterization")),
        ),
        owasp=("A05",),
        cwe=(89,),
    ),
    Code(
        "SF-SEC-705",
        "Code run from a string or unsafe loading",
        ("code.pattern.exec",),
        passed="No eval, exec or unsafe loading found in the code",
        sources=("code_scan",),
        preset=Preset(
            why="eval, exec and new Function run text as code, and pickle or full YAML loading "
            "can build any object. If any part of that text or file comes from outside, an "
            "attacker runs their own code on your server.",
            steps=(
                "Replace eval/exec with real parsing (JSON.parse, json.loads, ast.literal_eval) "
                "or a lookup table of allowed actions.",
                "Load YAML with yaml.safe_load and exchange data as JSON instead of pickle.",
                "If the input is always your own, note that next to the line and ignore the issue.",
            ),
        ),
        owasp=("A05", "A08"),
        cwe=(95, 502),
    ),
    Code(
        "SF-SEC-706",
        "Shell command built from input",
        ("code.pattern.shell",),
        passed="No shell commands built from values found in the code",
        sources=("code_scan",),
        preset=Preset(
            why="A command line built from values goes through a shell, where characters like ; "
            "and $( ) start new commands. Input that reaches it can run anything on the server.",
            steps=(
                "Run the program directly with a list of arguments and no shell.",
                "If a shell is really needed, quote every value (shlex.quote) and check it "
                "against what you expect.",
            ),
            snippet=Snippet("Python", 'subprocess.run(["tar", "-czf", "out.tgz", folder])'),
            refs=(owasp_cs("OS_Command_Injection_Defense"),),
        ),
        owasp=("A05",),
        cwe=(78,),
    ),
    Code(
        "SF-SEC-707",
        "Weak hashing or encryption",
        ("code.pattern.crypto",),
        passed="No weak hashing or encryption found in the code",
        sources=("code_scan",),
        preset=Preset(
            why="MD5, SHA-1, DES, RC4 and ECB mode are broken: hashes can be forged or cracked "
            "and the encryption leaks what it hides. Fine for cache keys, not for passwords, "
            "tokens or signatures.",
            steps=(
                "For passwords use bcrypt or argon2; for signatures and integrity SHA-256 or "
                "better; for encryption AES-GCM or ChaCha20-Poly1305.",
                "Where MD5 or SHA-1 only makes a cache key or checksum, mark it "
                "(usedforsecurity=False in Python) and ignore the issue.",
            ),
            refs=(owasp_cs("Cryptographic_Storage"), owasp_cs("Password_Storage")),
        ),
        owasp=("A04",),
        cwe=(327,),
    ),
    Code(
        "SF-SEC-708",
        "Certificate checks turned off",
        ("code.pattern.tls",),
        passed="No code that turns certificate checks off",
        sources=("code_scan",),
        preset=Preset(
            why="Without certificate checks anyone on the network path can pose as the server "
            "and read or change what your app sends and receives, including API keys.",
            steps=(
                "Remove verify=False, rejectUnauthorized: false, InsecureSkipVerify: true or "
                "NODE_TLS_REJECT_UNAUTHORIZED=0.",
                "For a private or self-signed certificate, give the client that CA's "
                "certificate instead.",
            ),
        ),
        owasp=("A04",),
        cwe=(295,),
    ),
    Code(
        "SF-SEC-709",
        "Password written in the code",
        ("code.pattern.password",),
        passed="No passwords written in the code",
        sources=("code_scan",),
        preset=Preset(
            why="A password in the source is readable by everyone who can read the repo, and it "
            "stays in the git history. Often it's only a placeholder: check before acting.",
            steps=(
                "If the value is real, change it at the service first.",
                "Read it from an environment variable or secret manager instead.",
                "If it is only a name or placeholder, ignore the issue.",
            ),
            refs=(owasp_cs("Secrets_Management"),),
        ),
        owasp=("A07",),
        cwe=(259,),
    ),
    Code(
        "SF-SEC-710",
        "HTML output not escaped",
        ("code.pattern.xss",),
        passed="No unescaped HTML output found in the code",
        sources=("code_scan",),
        preset=Preset(
            why="HTML built from values without escaping lets text a visitor controls become "
            "script on the page (cross-site scripting): it can act as the logged-in user.",
            steps=(
                "Let the template engine escape values (autoescape on; plain {} in React).",
                "Only use innerHTML, dangerouslySetInnerHTML, mark_safe or template.HTML on "
                "HTML you sanitized first (for example with DOMPurify).",
            ),
            refs=(owasp_cs("Cross_Site_Scripting_Prevention"),),
        ),
        owasp=("A05",),
        cwe=(79,),
    ),
    Code(
        "SF-SEC-711",
        "Other risky code pattern",
        ("code.pattern.",),
        sources=("code_scan",),
        catch_all=True,
        preset=Preset(
            why="A pattern that often leads to a security hole: debug mode left on, archive "
            "extraction without a path check, regexes that can hang, hidden Unicode and similar.",
            steps=(
                "Open the linked line and read the rule named in the evidence.",
                "Fix it, or ignore the issue with a note if the case can't happen in your app.",
            ),
        ),
    ),
    # 712-715: dependency risk (worker.jobs.code_deps, code_licenses).
    Code(
        "SF-SEC-712",
        "Dependency with a vulnerability attackers are using",
        ("code.exploited",),
        # No fixed "passed" text: the code scan says so only when the KEV list was there.
        attack=("T1190",),
        sources=("code_scan",),
        preset=Preset(
            why="CISA's Known Exploited Vulnerabilities list says this hole is being used in "
            "real attacks now, not just that it exists. These are the dependency holes to fix "
            "first.",
            steps=(
                "Update the package named in the evidence to the fixed version today and "
                "rebuild the lockfile.",
                "Deploy, and the next code scan closes this issue.",
                "CISA gives US agencies a due date to fix it (in the evidence); treat it as "
                "the latest date for yours too.",
            ),
        ),
        owasp=("A03",),
        cwe=(1395,),
    ),
    Code(
        "SF-SEC-713",
        "Malicious package in dependencies",
        ("code.malicious",),
        attack=("T1195.001",),
        passed="No known malicious packages in the dependencies",
        sources=("code_scan",),
        preset=Preset(
            why="This package version was published to attack the people who install it: it "
            "can steal keys and tokens from the machine it is installed on, or plant code in "
            "your build. Updating doesn't help; it has to go.",
            steps=(
                "Remove the package from the project and the lockfile, and reinstall from the "
                "clean lockfile.",
                "Rotate every secret the machines that installed it could read: CI and deploy "
                "keys, cloud tokens, .env files, npm or PyPI tokens.",
                "Check the lockfile's git history for when it came in and what pulled it in "
                "(a typo in a name, or a dependency of a dependency).",
                "Look at what those machines built and deployed since then.",
            ),
        ),
        owasp=("A03",),
        cwe=(506,),
    ),
    Code(
        "SF-SEC-714",
        "Dependency under a copyleft licence",
        ("code.license.strong",),
        # Passed only when licences were read (the code scan says so).
        sources=("code_scan",),
        preset=Preset(
            why="GPL, AGPL, SSPL and similar licences can require you to share your own source "
            "under the same licence when you give the software to others, and AGPL and SSPL "
            "even when people only use it over the network. This is not legal advice.",
            steps=(
                "Check what the package is used for and whether you distribute the app or run "
                "it as a service for others.",
                "If the licence doesn't fit, replace the package with a permissively licensed "
                "one (MIT, Apache-2.0, BSD).",
                "If you keep it, make sure you can meet the licence, or ask a lawyer when it "
                "matters.",
            ),
        ),
    ),
    Code(
        "SF-SEC-715",
        "Dependency under a weak copyleft licence",
        ("code.license.weak",),
        sources=("code_scan",),
        preset=Preset(
            why="LGPL, MPL, EPL and similar licences cover the package's own files: changes to "
            "those must be shared, but code that only uses the package usually doesn't have to "
            "be. Rarely a problem. This is not legal advice.",
            steps=(
                "Keep using it as a separate package; don't copy its code into your own files.",
                "If you change the package itself, publish those changes under its licence.",
            ),
        ),
    ),
    # 716-717: two more pattern categories, for what taint rules follow (worker.jobs.code_patterns).
    Code(
        "SF-SEC-716",
        "Outgoing request to an address from input",
        ("code.pattern.ssrf",),
        passed="No outgoing requests to an address from input found in the code",
        sources=("code_scan",),
        preset=Preset(
            why="If a visitor picks the address your server connects to, they can reach what "
            "only the server can reach: internal services, admin pages and cloud metadata "
            "addresses that hand out keys (server-side request forgery).",
            steps=(
                "Open the lines linked in the evidence and see which part of the address comes "
                "from the request.",
                "Keep the host fixed, or check it against a short list of allowed hosts.",
                "If visitors must give a full address, resolve it and refuse private and "
                "metadata addresses, and don't follow redirects without checking them too.",
            ),
            false_alarm="The check may live in another file or in a proxy in front: this scan "
            "follows data inside one file only.",
            refs=(owasp_cs("Server_Side_Request_Forgery_Prevention"),),
        ),
        owasp=("A01",),
        cwe=(918,),
    ),
    Code(
        "SF-SEC-717",
        "File path built from input",
        ("code.pattern.path",),
        passed="No file paths built from input found in the code",
        sources=("code_scan",),
        preset=Preset(
            why="A file name from a visitor can hold ../ and walk out of the folder you meant: "
            "they can read your config and keys, or overwrite files (path traversal).",
            steps=(
                "Open the lines linked in the evidence and see where the path comes from.",
                "Keep only the file name (basename, secure_filename), or better, look the file "
                "up from an id.",
                "If you need sub-folders, resolve the full path and check it still starts with "
                "the folder you meant before you open it.",
            ),
            false_alarm="The check may live in another file: this scan follows data inside one "
            "file only.",
            refs=(
                ("OWASP: Path traversal", "https://owasp.org/www-community/attacks/Path_Traversal"),
            ),
        ),
        owasp=("A01",),
        cwe=(22,),
    ),
    Code("SF-SEC-799", "Other code finding", ("code.",), catch_all=True),
]
