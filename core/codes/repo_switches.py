"""SF-SEC codes 760 to 763 (in the 700 "Code" subgroup) for code pattern categories that are a
switch in the app's own code rather than a path of data: ordinary random numbers used for a
secret, cookie protections switched off, every website allowed to call the app with the
visitor's sign-in, and the developer error page left on. The words are ours, written for
someone who doesn't write code. First used by the C# rules (worker.jobs.code_patterns.own_dotnet).
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes, worker.jobs.code_patterns.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import owasp_cs

S = ("code_scan",)
LEARN = "https://learn.microsoft.com/en-us/"

REPO_SWITCHES: list[Code] = [
    Code(
        "SF-SEC-760",
        "Guessable random numbers used for a secret",
        ("code.pattern.random",),
        passed="No secrets made with guessable random numbers found in the code",
        sources=S,
        preset=Preset(
            why="An ordinary random number generator is built for games and test data: its "
            "numbers follow a pattern that can be worked out. Here it makes a token, a "
            "password or a key. Someone who works out the pattern can guess the next reset "
            "link or session and use it.",
            steps=(
                "Open the lines linked in the evidence.",
                "Make the value with the secure generator instead: RandomNumberGenerator in "
                ".NET, the secrets module in Python, crypto.randomBytes in Node.",
                "Change any long-lived secret the old code made.",
            ),
            snippet=Snippet(
                "C#",
                "var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));",
            ),
            false_alarm="The value is not a secret: a sample row, a display colour, a retry delay.",
            refs=(
                (
                    "Microsoft Learn: System.Random",
                    LEARN + "dotnet/api/system.random",
                ),
                owasp_cs("Cryptographic_Storage"),
            ),
        ),
        owasp=("A04",),
        cwe=(338,),
    ),
    Code(
        "SF-SEC-761",
        "Cookie protections switched off",
        ("code.pattern.cookie",),
        passed="No sign-in cookies with their protections switched off found in the code",
        sources=S,
        preset=Preset(
            why="Two marks protect the cookie that keeps someone signed in. HttpOnly keeps "
            "scripts on the page from reading it, and Secure keeps it off plain http. This code "
            "switches one of them off, so a script injected into a page or someone on the same "
            "network can take the cookie and act as that person.",
            steps=(
                "Open the lines linked in the evidence.",
                "Set HttpOnly and Secure to true, or remove the line where true is the default.",
                "If your own JavaScript must read a value, put that value in a second cookie "
                "that holds no sign-in.",
            ),
            snippet=Snippet(
                "C#",
                "options.Cookie.HttpOnly = true;\n"
                "options.Cookie.SecurePolicy = CookieSecurePolicy.Always;",
            ),
            false_alarm="The cookie holds nothing that signs anyone in, such as a theme or a "
            "language choice.",
            refs=(
                (
                    "Microsoft Learn: CookieOptions",
                    LEARN + "dotnet/api/microsoft.aspnetcore.http.cookieoptions",
                ),
                owasp_cs("Session_Management"),
            ),
        ),
        owasp=("A02",),
        cwe=(1004, 614),
    ),
    Code(
        "SF-SEC-762",
        "Any website may call the app as the signed-in visitor",
        ("code.pattern.cors",),
        passed="No code that lets every website call the app with the visitor's sign-in",
        sources=S,
        preset=Preset(
            why="Browsers stop one website from reading another's data unless the other site "
            "says it may. This code tells the browser that every website may, and may send the "
            "visitor's sign-in along. A page on any other site can then read or change a "
            "signed-in visitor's data in the background.",
            steps=(
                "Open the lines linked in the evidence.",
                "Name the sites that may call the app (WithOrigins in ASP.NET Core) instead of "
                "allowing all of them.",
                "Keep AllowCredentials only for those named sites.",
            ),
            snippet=Snippet(
                "C#",
                'policy.WithOrigins("https://app.example.com").AllowCredentials();',
            ),
            false_alarm="The app never signs anyone in with a cookie, only with a token the "
            "caller puts in a header.",
            refs=(
                (
                    "Microsoft Learn: Enable CORS in ASP.NET Core",
                    LEARN + "aspnet/core/security/cors",
                ),
            ),
        ),
        owasp=("A02",),
        cwe=(942,),
    ),
    Code(
        "SF-SEC-763",
        "Developer error page left on",
        ("code.pattern.debug",),
        passed="No developer error page switched on outside development found in the code",
        sources=S,
        preset=Preset(
            why="The developer error page shows what went wrong in full: the code around the "
            "failing line, the request and often settings. This code switches it on without "
            "checking that the app runs in development. On the live site every visitor who "
            "triggers an error sees those details, which is a map for an attacker.",
            steps=(
                "Open the lines linked in the evidence.",
                "Switch the page on only inside a development check, and send everyone else to "
                "a plain error page.",
            ),
            snippet=Snippet(
                "C#",
                "if (app.Environment.IsDevelopment())\n"
                "{\n"
                "    app.UseDeveloperExceptionPage();\n"
                "}\n"
                "else\n"
                "{\n"
                '    app.UseExceptionHandler("/Error");\n'
                "}",
            ),
            false_alarm="The check for development is made in another file before this code runs.",
            refs=(
                (
                    "Microsoft Learn: Handle errors in ASP.NET Core",
                    LEARN + "aspnet/core/fundamentals/error-handling",
                ),
            ),
        ),
        owasp=("A02",),
        cwe=(489,),
    ),
]
