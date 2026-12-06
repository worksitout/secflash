"""Preset text for SF-SEC-601 to 630 (mostly ZAP's attack tests) and the API test (SF-SEC-681);
ZAP_TEXT also merges the passive rules' text from core.codes.zap_passive_text. Checked against
ZAP's alert docs (2026-10). Uses: core.codes.model, core.codes.stack_examples,
core.codes.zap_passive_text.
Used by: core.codes.zap.
"""

from core.codes.model import Preset, Snippet
from core.codes.stack_examples import (
    BLOCK_DOTFILES,
    SLOW_SERVER,
    owasp_cs,
    zap_alert,
)
from core.codes.zap_passive_text import ZAP_PASSIVE_TEXT

ZAP_TEXT: dict[str, Preset] = {
    "SF-SEC-601": Preset(
        why="ZAP could change a database query by sending crafted input. An attacker can use this "
        "to read, change or delete data, often the whole database.",
        steps=(
            "Find the parameter named in the evidence and the query that uses it.",
            "Use parameterised queries (placeholders) or your ORM's query builder; never build SQL "
            "by joining strings with user input.",
            "Re-run the ZAP full scan against a staging copy to confirm.",
        ),
        examples=(
            Snippet("Node (pg)", 'await pool.query("SELECT * FROM users WHERE id = $1", [id])'),
            Snippet("Python", 'cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))'),
            Snippet(
                "PHP (PDO)",
                '$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");\n'
                "$stmt->execute([$id]);",
            ),
        ),
        false_alarm=SLOW_SERVER,
        refs=(owasp_cs("SQL_Injection_Prevention"), zap_alert(40018)),
    ),
    "SF-SEC-602": Preset(
        why="Input sent to the page comes back out as HTML, so a crafted link can run an "
        "attacker's script in a visitor's browser, with their login.",
        steps=(
            "Escape the parameter named in the evidence wherever it is written into the page "
            "(template engines do this by default; check for 'raw' or dangerouslySetInnerHTML).",
            "Add a strict content security policy as a second line of defence.",
        ),
        refs=(owasp_cs("Cross_Site_Scripting_Prevention"), zap_alert(40012)),
    ),
    "SF-SEC-603": Preset(
        why="With Access-Control-Allow-Origin: * any website a visitor opens can call this address "
        "and read the answer. That's fine for public, cookie-less data and a leak for anything "
        "personal.",
        steps=(
            "Decide which origins really need to call it (usually only your own site).",
            "Send that origin instead of *, or no CORS header at all for same-site calls.",
        ),
        examples=(
            Snippet(
                "nginx",
                'add_header Access-Control-Allow-Origin "https://app.example.com" always;\n'
                'add_header Vary "Origin" always;',
            ),
            Snippet(
                "Express (cors)",
                'const cors = require("cors")\n'
                'app.use(cors({ origin: "https://app.example.com" }))',
            ),
        ),
        false_alarm="Public data that needs no login (web fonts, a public API, open data) is meant "
        "to be readable by any site.",
        refs=(owasp_cs("HTML5_Security"), zap_alert(10098)),
    ),
    "SF-SEC-604": Preset(
        why="Something a user saved (a comment, a profile name) is shown later to other "
        "visitors as HTML. One crafted post runs a script in the browser of everyone who "
        "views it, with their "
        "login.",
        steps=(
            "Find where the saved value from the evidence is shown, and escape it there (template "
            "engines do this by default; look for 'raw', |safe or dangerouslySetInnerHTML).",
            "If users may post rich text, clean it with a sanitiser such as DOMPurify before "
            "showing it.",
            "Add a strict content security policy as a second line of defence.",
        ),
        examples=(
            Snippet(
                "JavaScript (DOMPurify)",
                'import DOMPurify from "dompurify"\n'
                "el.innerHTML = DOMPurify.sanitize(comment.html)",
            ),
            Snippet("React", "// React escapes this for you\n<p>{comment.text}</p>"),
        ),
        refs=(owasp_cs("Cross_Site_Scripting_Prevention"), zap_alert(40014)),
    ),
    "SF-SEC-605": Preset(
        why="A file name taken from the request lets ZAP read files outside the folder it should "
        "stay in, such as configuration files with passwords.",
        steps=(
            "Never build file paths from request input; look files up by id instead.",
            "If you must, resolve the path and check it stays inside the allowed folder.",
        ),
        examples=(
            Snippet(
                "Node",
                'const path = require("path")\nconst file = path.resolve(BASE, req.query.name)\n'
                "if (!file.startsWith(BASE + path.sep)) return res.sendStatus(400)",
            ),
            Snippet(
                "Python",
                "from pathlib import Path\nfile = (BASE / name).resolve()\n"
                "if not file.is_relative_to(BASE):\n    abort(400)",
            ),
        ),
        refs=(owasp_cs("Input_Validation"), zap_alert(6)),
    ),
    "SF-SEC-606": Preset(
        why="Your site forwards visitors to any address given in the link, so phishing mails can "
        "use your trusted domain to send people to a fake login page.",
        steps=(
            "Only redirect to paths on your own site, or to a fixed list of allowed hosts.",
            "Reject absolute URLs in the redirect parameter.",
        ),
        refs=(owasp_cs("Unvalidated_Redirects_and_Forwards"), zap_alert(20019)),
    ),
    "SF-SEC-607": Preset(
        why="ZAP made the server run a command of its choosing by adding characters like ; or | "
        "to a parameter. An attacker can run anything the app's user can: read files, "
        "install malware, "
        "reach your database.",
        steps=(
            "Find the code that runs a program with the parameter named in the evidence.",
            "Don't pass input through a shell: use the language's own function for the job, or run "
            "the program with a list of arguments.",
            "If input must choose an option, check it against a fixed list of allowed values.",
        ),
        examples=(
            Snippet(
                "Node",
                "// risky: exec(`convert ${input} out.png`)\nconst { execFile } = "
                'require("child_process")\nexecFile("convert", [input, "out.png"])',
            ),
            Snippet(
                "Python",
                "# risky: subprocess.run(f'convert {src} out.png', shell=True)\n"
                'subprocess.run(["convert", src, "out.png"], check=True)',
            ),
        ),
        false_alarm=SLOW_SERVER,
        refs=(owasp_cs("OS_Command_Injection_Defense"), zap_alert(90020)),
    ),
    "SF-SEC-608": Preset(
        why="The app loaded a file from an address given in the request. If it runs that file (as "
        "PHP's include does), an attacker can run their own code on your server.",
        steps=(
            "Never pass request input to include, require or a template loader.",
            "Map the parameter to a fixed list of allowed files instead.",
            "In PHP keep allow_url_include off (the default).",
        ),
        examples=(
            Snippet("php.ini", "allow_url_include = Off"),
            Snippet(
                "PHP",
                "$pages = ['home' => 'home.php', 'about' => 'about.php'];\n"
                "include $pages[$_GET['page']] ?? 'home.php';",
            ),
        ),
        refs=(owasp_cs("Input_Validation"), zap_alert(7)),
    ),
    "SF-SEC-609": Preset(
        why="The XML parser follows external entities in XML the app receives, so an attacker can "
        "make it read files on the server or call internal addresses.",
        steps=(
            "Turn off DTDs (or at least external entities) in the XML parser the app uses.",
            "In Python use defusedxml instead of the standard XML modules.",
            "Accept JSON instead of XML where you can.",
        ),
        examples=(
            Snippet("Python", "import defusedxml.ElementTree as ET\ntree = ET.fromstring(body)"),
            Snippet(
                "Java",
                "DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();\n"
                'dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
            ),
        ),
        refs=(owasp_cs("XML_External_Entity_Prevention"), zap_alert(90023)),
    ),
    "SF-SEC-610": Preset(
        why="The page's own JavaScript takes part of the address (the query or the #hash) and "
        "writes it into the page as HTML, so a crafted link runs a script in the visitor's "
        "browser.",
        steps=(
            "Find the script that reads location, document.URL or the hash.",
            "Write the value with textContent (or your framework's normal binding), not innerHTML, "
            "document.write or eval.",
            "If you must insert HTML, clean it with DOMPurify first.",
        ),
        examples=(
            Snippet(
                "JavaScript",
                "// risky\nel.innerHTML = decodeURIComponent(location.hash.slice(1))\n"
                "// safe\nel.textContent = decodeURIComponent(location.hash.slice(1))",
            ),
        ),
        refs=(owasp_cs("DOM_based_XSS_Prevention"), zap_alert(40026)),
    ),
    "SF-SEC-611": Preset(
        why="ZAP found a form with no anti-CSRF token. If the form changes something and relies "
        "only on the login cookie, another site can submit it on a visitor's behalf.",
        steps=(
            "Check whether the form changes data. Search forms and similar are fine.",
            "If it does, add your framework's CSRF token, or rely on SameSite=Lax cookies plus an "
            "Origin check.",
        ),
        false_alarm="Forms that change nothing (search, filters) don't need a token; ZAP flags "
        "every form without one.",
        refs=(owasp_cs("Cross-Site_Request_Forgery_Prevention"), zap_alert(10202)),
    ),
    "SF-SEC-612": Preset(
        why="Input is written into a response header without its line breaks removed, so an "
        "attacker can add headers of their own (set a cookie, for example) or split the answer in "
        "two.",
        steps=(
            "Find the header that carries the parameter from the evidence (often a redirect's "
            "Location or a cookie).",
            "Remove carriage returns and line feeds (\\r and \\n) from any value put into a "
            "header.",
            "Update the framework or server: current versions refuse such values.",
        ),
        refs=(owasp_cs("Injection_Prevention"), zap_alert(40003)),
    ),
    "SF-SEC-613": Preset(
        why="Input is run as code on the server (through eval or something like it), so an "
        "attacker can run their own code with the app's rights.",
        steps=(
            "Find the eval, exec, Function() or similar call that receives the parameter.",
            "Remove it: parse data with a parser (JSON.parse, json.loads) and pick behaviour "
            "from a fixed list.",
        ),
        examples=(
            Snippet(
                "JavaScript",
                "// risky: eval(req.body.data)\nconst data = JSON.parse(req.body.data)",
            ),
            Snippet(
                "Python",
                "# risky: eval(request.form['data'])\ndata = json.loads(request.form['data'])",
            ),
        ),
        refs=(owasp_cs("Injection_Prevention"), zap_alert(90019)),
    ),
    "SF-SEC-614": Preset(
        why="The server runs Server-Side Include directives (<!--#exec ... -->) found in input, "
        "which can show files or run commands.",
        steps=(
            "Turn SSI off wherever you don't need it.",
            "Escape input written into pages the server processes for SSI.",
        ),
        examples=(
            Snippet("Apache", "Options -Includes"),
            Snippet("nginx", "ssi off;  # the default; check no location turns it on"),
        ),
        refs=(owasp_cs("Injection_Prevention"), zap_alert(40009)),
    ),
    "SF-SEC-615": Preset(
        why="The server lists the files in a folder, so anyone can browse and download everything "
        "in it, including files you never linked to.",
        steps=(
            "Turn off directory listing in the web server.",
            "Check the folder for files that shouldn't be public at all.",
        ),
        examples=(
            Snippet("nginx", "autoindex off;  # the default; remove any autoindex on"),
            Snippet("Apache", "Options -Indexes"),
            Snippet("Caddy", "# remove 'browse' from file_server\nfile_server"),
        ),
        false_alarm="A folder meant to be browsed (a public downloads page) is fine.",
        refs=(zap_alert(0),),
    ),
    "SF-SEC-616": Preset(
        why="The server returns source code (a Java WEB-INF file, Subversion metadata, or a script "
        "shown as text), which can hold passwords and shows how the app works.",
        steps=(
            "Open the address in the evidence and see what is exposed.",
            "Don't deploy version-control folders (.svn, .git) or build sources to the web root.",
            "Block those paths in the web server, and rotate any password the files contained.",
        ),
        examples=BLOCK_DOTFILES,
        refs=(zap_alert(10045), zap_alert(42), zap_alert(43)),
    ),
    "SF-SEC-617": Preset(
        why="The .env file usually holds database passwords and API keys. Anyone who knows the "
        "address can download it, and bots try it on every site.",
        steps=(
            "Remove the file from the public folder; keep it outside the web root.",
            "Treat every key in it as leaked: rotate them all.",
            "Block dotfiles in the web server so this can't happen again.",
        ),
        examples=BLOCK_DOTFILES,
        refs=(owasp_cs("Secrets_Management"), zap_alert(40034)),
    ),
    "SF-SEC-618": Preset(
        why="A backup or old copy (index.php.bak, site.old, a .swp file) is served as a plain "
        "download, with source code and sometimes passwords or data.",
        steps=(
            "Delete backup and old copies from the web root; keep backups somewhere else.",
            "Block common backup file endings in the web server.",
        ),
        examples=(
            Snippet("nginx", "location ~* (\\.(bak|old|orig|save|swp|tmp)|~)$ {\n  deny all;\n}"),
            Snippet(
                "Apache",
                '<FilesMatch "(\\.(bak|old|orig|save|swp|tmp)|~)$">\n  Require all denied\n'
                "</FilesMatch>",
            ),
        ),
        refs=(zap_alert(10095),),
    ),
    "SF-SEC-619": Preset(
        why="ZAP sent a request with the Host header set to the cloud metadata address "
        "(169.254.169.254) and got a success back. A proxy that forwards to the Host it is given "
        "can leak the server's cloud credentials.",
        steps=(
            "Check the response in the evidence really holds metadata (instance ids, keys).",
            "In nginx, never proxy_pass to $host or $http_host; use a fixed upstream.",
            "On AWS require IMDSv2 tokens, which plain forwarded requests can't get.",
        ),
        examples=(
            Snippet(
                "nginx",
                "# risky: proxy_pass http://$host;\nlocation / {\n  proxy_pass http://app_upstream;\n}",
            ),
            Snippet(
                "AWS CLI",
                "aws ec2 modify-instance-metadata-options \\\n  --instance-id i-0123456789abcdef0 "
                "\\\n  --http-tokens required",
            ),
        ),
        false_alarm="ZAP judges by the status code only; if the answer is your normal page and not "
        "metadata, it's a false alarm.",
        refs=(owasp_cs("Server_Side_Request_Forgery_Prevention"), zap_alert(90034)),
    ),
    "SF-SEC-681": Preset(
        why="Schemathesis sent requests that follow your API description and the endpoint crashed, "
        "answered outside the description or accepted input it should refuse. Crashes and "
        "unchecked input are where real bugs and holes hide.",
        steps=(
            "Replay the request in the evidence against a staging copy.",
            "Validate the input on the server and return a 4xx for bad input, never a 500.",
            "Update the OpenAPI file if the answer is right and the description is wrong.",
        ),
        refs=(owasp_cs("REST_Security"), owasp_cs("Input_Validation")),
    ),
    "SF-SEC-682": Preset(
        why="A test for a hole on CISA's list of holes attackers are really using got the answer "
        "a vulnerable system gives. Attackers scan the whole internet for these, so treat it as "
        "urgent.",
        steps=(
            "Open the evidence to see which product and CVE matched.",
            "Update that product to a fixed version, or take it off the internet until you can.",
            "Check its logs for signs someone got in first, and change any keys it held.",
            "Run Known-exploited holes again from New report to confirm it's gone.",
        ),
        false_alarm="Some templates judge by a version or a page's wording, and a backported fix "
        "keeps the old version number. Check the product's own advisory before you rule it out.",
        refs=(
            (
                "CISA: Known Exploited Vulnerabilities catalog",
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            ),
        ),
    ),
    **ZAP_PASSIVE_TEXT,
}
