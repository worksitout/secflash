"""Our preset text for ZAP's passive and file-finding rules SF-SEC-631 to 659: why it matters,
fix steps, stack examples, when it may be a false alarm, and references. Rule meanings checked
against https://www.zaproxy.org/docs/alerts/ (2026-10).
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes.zap_text.
"""

from core.codes.model import Preset, Snippet
from core.codes.stack_examples import (
    BLOCK_DOTFILES,
    NO_STORE,
    SLOW_SERVER,
    header_examples,
    mdn_header,
    owasp_cs,
    zap_alert,
)

ZAP_PASSIVE_TEXT: dict[str, Preset] = {
    "SF-SEC-631": Preset(
        why="The page loads a script from another domain. If that domain or file is ever changed, "
        "the new script runs on your page with full access to it and your visitors.",
        steps=(
            "Check the script's host is one you chose and trust.",
            "Host the file yourself, or pin it with Subresource Integrity (an integrity hash) so a "
            "changed file won't run.",
            "List the allowed script hosts in your content security policy.",
        ),
        examples=(
            Snippet(
                "HTML",
                '<script src="https://cdn.example.com/lib.min.js"\n'
                '  integrity="sha384-..." crossorigin="anonymous"></script>',
            ),
        ),
        false_alarm="Scripts from a CDN or service you chose on purpose are normal; this is a note "
        "to review the list, not a hole.",
        refs=(
            (
                "MDN: Subresource Integrity",
                "https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Subresource_Integrity",
            ),
            owasp_cs("Third_Party_Javascript_Management"),
            zap_alert(10017),
        ),
    ),
    "SF-SEC-633": Preset(
        why="The response has no Cache-Control header, or a loose one, so browsers and proxies may "
        "keep a copy. That only matters for pages with personal or private data.",
        steps=(
            "For pages and API answers with personal data, send Cache-Control: no-store.",
            "For static files with a hash in the name, public, max-age=31536000, immutable is "
            "right.",
        ),
        examples=NO_STORE,
        false_alarm="Public pages and static files are meant to be cached; ignore it for those.",
        refs=(mdn_header("Cache-Control"), zap_alert(10015)),
    ),
    "SF-SEC-634": Preset(
        why="Shared caches (a company proxy, a CDN) may store this response and serve it to other "
        "people. If it holds one user's data, the next user can see it.",
        steps=(
            "Check whether the response is the same for everyone.",
            "If it is personal, send Cache-Control: private or no-store.",
        ),
        examples=NO_STORE,
        false_alarm="Public pages and static files are meant to be cached; ignore it for those.",
        refs=(owasp_cs("Web_Cache_Security"), mdn_header("Cache-Control"), zap_alert(10049)),
    ),
    "SF-SEC-635": Preset(
        why="A value from the address or a form ends up inside an HTML attribute. Not a hole by "
        "itself, but if quotes aren't escaped it becomes cross-site scripting.",
        steps=(
            "Check the attribute value is quoted and escaped where it is written.",
            "Never put input into event attributes (onclick), style, or href without checking it "
            "starts with http(s).",
        ),
        false_alarm="ZAP flags every echoed value; if quotes are escaped it's fine. It's a hint "
        "for manual testing.",
        refs=(owasp_cs("Cross_Site_Scripting_Prevention"), zap_alert(10031)),
    ),
    "SF-SEC-636": Preset(
        why="Error pages that show stack traces or database errors tell an attacker your "
        "frameworks, file paths and sometimes queries.",
        steps=(
            "Turn off debug mode in production.",
            "Show a plain error page and log the details on the server only.",
        ),
        examples=(
            Snippet("php.ini", "display_errors = Off\nlog_errors = On"),
            Snippet("Django", "# settings.py\nDEBUG = False"),
            Snippet("Laravel", "# .env\nAPP_DEBUG=false"),
            Snippet(
                "Express (environment)", "# Express hides stack traces when\nNODE_ENV=production"
            ),
        ),
        refs=(owasp_cs("Error_Handling"), zap_alert(90022)),
    ),
    "SF-SEC-637": Preset(
        why="A page shows a debug or error message from the server (a PHP warning, a framework "
        "error). It tells attackers what you run and where.",
        steps=(
            "Open the page in the evidence and find the message.",
            "Turn off debug output in production and log errors on the server instead.",
        ),
        examples=(
            Snippet("php.ini", "display_errors = Off\nlog_errors = On"),
            Snippet("Django", "# settings.py\nDEBUG = False"),
            Snippet("Laravel", "# .env\nAPP_DEBUG=false"),
            Snippet(
                "Express (environment)", "# Express hides stack traces when\nNODE_ENV=production"
            ),
        ),
        false_alarm="ZAP matches known error phrases; a help page that quotes an error message can "
        "match.",
        refs=(owasp_cs("Error_Handling"), zap_alert(10023)),
    ),
    "SF-SEC-638": Preset(
        why="The address holds something that looks sensitive (a password, token, email or card "
        "number). Addresses end up in server logs, browser history and the Referer sent to other "
        "sites.",
        steps=(
            "Send such values in the request body (POST) or a header, not the address.",
            "For reset and sign-in links, use a short-lived, single-use token and redirect to a "
            "clean address once it is used.",
        ),
        false_alarm="ZAP matches parameter names like token or key; a public, non-secret value "
        "with such a name is fine.",
        refs=(zap_alert(10024),),
    ),
    "SF-SEC-639": Preset(
        why="A response holds something that looks like personal data, such as a payment card "
        "number. Anyone who can load the page or intercept it can read it.",
        steps=(
            "Check whether it's real data and who can see this response.",
            "Return only the fields the page needs; show cards as the last four digits.",
        ),
        false_alarm="Long numbers (order ids, test cards like 4111 1111 1111 1111) can pass the "
        "card-number check.",
        refs=(owasp_cs("User_Privacy_Protection"), zap_alert(10062)),
    ),
    "SF-SEC-640": Preset(
        why="The response contains a Unix timestamp. Almost always harmless; it only matters if it "
        "reveals something like when a secret was made.",
        steps=(
            "Check what the time is of.",
            "If it's harmless, ignore this issue with a reason.",
        ),
        false_alarm="Build times, cache-busters and ids often look like timestamps.",
        refs=(zap_alert(10096),),
    ),
    "SF-SEC-642": Preset(
        why="The response contains base64-encoded data. Base64 hides nothing; if it decodes to a "
        "token, key or personal data, anyone can read it.",
        steps=(
            "Decode the value in the evidence and look at what it holds.",
            "If it's a secret or personal data, stop sending it; otherwise ignore this issue.",
        ),
        false_alarm="Inline images, fonts and framework state are base64 too and are usually fine.",
        refs=(zap_alert(10094),),
    ),
    "SF-SEC-643": Preset(
        why="The response contains a value that looks like a hash. If it's a password hash, "
        "attackers can try to crack it offline.",
        steps=(
            "Check what the hash is of.",
            "Never send password hashes to the browser; file checksums and ids are fine.",
        ),
        false_alarm="ETags, file hashes in asset names and commit ids look like hashes too.",
        refs=(owasp_cs("Password_Storage"), zap_alert(10097)),
    ),
    "SF-SEC-644": Preset(
        why="ZAP noticed the site builds its pages with JavaScript. That's a note about how the "
        "site is made, not a problem: ZAP's plain crawler may miss pages on such sites.",
        steps=("Nothing to fix in the site. Ignore this issue with a reason if you like.",),
        false_alarm="Always informational.",
        refs=(zap_alert(10109),),
    ),
    "SF-SEC-645": Preset(
        why="ZAP found a session token in a response (a cookie or header). That's how logins "
        "work; ZAP reports it so it can follow the session.",
        steps=(
            "Nothing to fix for this note.",
            "Check the token isn't also put in the address or in browser storage.",
        ),
        false_alarm="Always informational: ZAP says there is nothing to fix.",
        refs=(owasp_cs("Session_Management"), zap_alert(10112)),
    ),
    "SF-SEC-641": Preset(
        why="Comments don't run, but words like TODO, debug or admin in shipped files can hint at "
        "unfinished or hidden code paths. ZAP is often unsure about these.",
        steps=(
            "Open the file named in the evidence and look at the comment.",
            "Remove it if it reveals something; otherwise ignore this issue with a reason.",
        ),
        false_alarm="Minified libraries are full of harmless comments with these words.",
        refs=(zap_alert(10027),),
    ),
    "SF-SEC-646": Preset(
        why="A script uses functions such as eval or innerHTML. They are only dangerous when "
        "data an attacker controls reaches them, which leads to cross-site scripting.",
        steps=(
            "Check whether data from the address, storage or users ever reaches these calls.",
            "Where it does, use safer ones: JSON.parse instead of eval, textContent instead of "
            "innerHTML.",
        ),
        false_alarm="Libraries and framework bundles contain these functions; it only matters "
        "when attacker-controlled data reaches them.",
        refs=(owasp_cs("DOM_based_XSS_Prevention"), zap_alert(10110)),
    ),
    "SF-SEC-647": Preset(
        why="A redirect carries a large page in its body. Often the app built the protected page "
        "before redirecting to the login, so the private content is sent anyway.",
        steps=(
            "Open the redirect's body from the evidence and look for private data.",
            "Stop the code right after sending the redirect (in PHP, exit after header()).",
        ),
        examples=(Snippet("PHP", "header('Location: /login');\nexit;"),),
        refs=(zap_alert(10044),),
    ),
    "SF-SEC-648": Preset(
        why="The site asks for a login with HTTP basic or digest authentication over plain http, "
        "so anyone on the network can read the password and reuse it.",
        steps=(
            "Serve the page over https only.",
            "Prefer a normal login form with a session cookie for anything public-facing.",
        ),
        refs=(owasp_cs("Authentication"), zap_alert("10105-2")),
    ),
    "SF-SEC-649": Preset(
        why="The ELMAH error log (elmah.axd) of an ASP.NET app is readable. It holds full error "
        "details, often with cookies and form data of real visitors.",
        steps=(
            "Allow only local access to ELMAH, or put it behind an admin login.",
            "Remove ELMAH from production if you don't use it.",
        ),
        examples=(
            Snippet("web.config", '<elmah>\n  <security allowRemoteAccess="false" />\n</elmah>'),
        ),
        refs=(zap_alert(40028),),
    ),
    "SF-SEC-650": Preset(
        why="The server hands out its .htaccess file, which shows rewrite rules, protected folders "
        "and sometimes the path to a password file.",
        steps=(
            "Block .ht* files in the web server (Apache does by default; check it wasn't removed).",
            "If the site runs on nginx, .htaccess isn't used there: delete it or block it.",
        ),
        examples=(
            Snippet("Apache", '<Files ".ht*">\n  Require all denied\n</Files>'),
            Snippet("nginx", "location ~ /\\.ht {\n  deny all;\n}"),
        ),
        refs=(zap_alert(40032),),
    ),
    "SF-SEC-651": Preset(
        why="Spring Boot's Actuator endpoints answer from the internet. Some (env, heapdump, "
        "configprops) can reveal passwords, keys and memory contents.",
        steps=(
            "Expose only health over the web, or move Actuator to a separate, private port.",
            "Put any other endpoint you need behind a login.",
        ),
        examples=(
            Snippet(
                "application.properties",
                "management.endpoints.web.exposure.include=health\nmanagement.server.port=8081",
            ),
        ),
        false_alarm="If only /actuator/health answers, that's Spring's default and mostly "
        "harmless; check that env and heapdump are closed.",
        refs=(zap_alert(40042),),
    ),
    "SF-SEC-652": Preset(
        why="A hidden file or folder (.git, .DS_Store, an IDE folder) is readable. A .git folder "
        "lets anyone rebuild your source code and its history, secrets included.",
        steps=(
            "Remove the file from what you deploy.",
            "Block dotfiles in the web server.",
            "If it was .git, rotate every secret that was ever committed.",
        ),
        examples=BLOCK_DOTFILES,
        refs=(zap_alert(40035),),
    ),
    "SF-SEC-653": Preset(
        why="The server runs an old Bash with the Shellshock hole (CVE-2014-6271): a crafted "
        "header to a CGI script runs commands on the server.",
        steps=(
            "Update Bash and the whole operating system.",
            "Remove CGI scripts you don't need.",
        ),
        false_alarm=SLOW_SERVER,
        refs=(
            ("NVD: CVE-2014-6271", "https://nvd.nist.gov/vuln/detail/CVE-2014-6271"),
            zap_alert(10048),
        ),
    ),
    "SF-SEC-654": Preset(
        why="The session id is put in the address (;jsessionid= or PHPSESSID=). It leaks through "
        "logs, shared links and the Referer, and whoever has it is logged in as that user.",
        steps=("Keep session ids in cookies only and turn off session ids in addresses.",),
        examples=(
            Snippet("php.ini", "session.use_only_cookies = 1\nsession.use_trans_sid = 0"),
            Snippet(
                "Java (web.xml)",
                "<session-config>\n  <tracking-mode>COOKIE</tracking-mode>\n</session-config>",
            ),
        ),
        refs=(owasp_cs("Session_Management"), zap_alert(3)),
    ),
    "SF-SEC-655": Preset(
        why="A response shows a private network address (10.x, 172.16-31.x, 192.168.x). It "
        "tells an attacker how your internal network is laid out.",
        steps=(
            "Find where it appears (a header, an error, a page) from the evidence.",
            "Remove it; proxies and load balancers often add it in a header you can turn off.",
        ),
        false_alarm="Example addresses in docs and version numbers like 10.0.0.1 can match.",
        refs=(zap_alert(2),),
    ),
    "SF-SEC-656": Preset(
        why="An address with something sensitive in it (a token, an email) is sent to other sites "
        "in the Referer header when visitors click a link or the page loads a file.",
        steps=(
            "Take the sensitive value out of the address.",
            "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer on those "
            "pages).",
        ),
        examples=header_examples(
            "Referrer-Policy",
            "strict-origin-when-cross-origin",
            'app.use(helmet({ referrerPolicy: { policy: "strict-origin-when-cross-origin" } }))',
        ),
        refs=(mdn_header("Referrer-Policy"), zap_alert(10025)),
    ),
    "SF-SEC-657": Preset(
        why="The site answers only over plain http. Everything visitors send and receive, "
        "passwords included, can be read and changed on the way.",
        steps=(
            "Get a certificate (Let's Encrypt is free; Caddy and most hosts do it for you).",
            "Serve the site over https, redirect http to https, then add HSTS.",
        ),
        examples=(
            Snippet(
                "Caddy",
                "# Caddy gets the certificate on its own\nexample.com {\n"
                "  reverse_proxy localhost:3000\n}",
            ),
            Snippet("nginx (certbot)", "sudo certbot --nginx -d example.com"),
            Snippet("Apache (certbot)", "sudo certbot --apache -d example.com"),
        ),
        refs=(owasp_cs("Transport_Layer_Security"), zap_alert(10106)),
    ),
    "SF-SEC-658": Preset(
        why="The server accepts an HTTP method the site doesn't seem to need (such as TRACE, PUT "
        "or DELETE). Extra methods can let someone change files or read headers they shouldn't.",
        steps=(
            "Allow only the methods the app uses (usually GET, HEAD and POST for a website).",
            "Turn TRACE off.",
        ),
        examples=(
            Snippet("nginx", "location / {\n  limit_except GET HEAD POST {\n    deny all;\n  }\n}"),
            Snippet("Apache", "TraceEnable Off"),
        ),
        false_alarm="REST APIs use PUT, PATCH and DELETE on purpose; that's fine when they require "
        "a login.",
        refs=(
            (
                "MDN: TRACE method",
                "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Methods/TRACE",
            ),
            zap_alert(90028),
        ),
    ),
    "SF-SEC-659": Preset(
        why="An https page loads something over plain http (ZAP's 'secure pages include mixed "
        "content'). That file can be read or swapped on the way; a swapped script takes over the "
        "page.",
        steps=(
            "Change the http:// addresses in the page to https://.",
            "Add upgrade-insecure-requests to your CSP as a safety net.",
        ),
        examples=header_examples("Content-Security-Policy", "upgrade-insecure-requests"),
        refs=(
            (
                "MDN: Mixed content",
                "https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Mixed_content",
            ),
            zap_alert(10040),
        ),
    ),
}
