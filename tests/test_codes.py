"""Tests for the SecFlash code catalogue: codes are frozen (never renumbered or reused), every
check_id the code base emits maps to a real code (not the "Other" catch-all), unknown ones fall back
without raising, and every Security and Exposure code has an OWASP Top 10 label or a reason it has
none. Hosting, server and uptime codes have tests/test_codes_outside_reports.py.

Uses: core.codes, the worker sources (read as text). Used by: pytest.
"""

import re
from pathlib import Path

from core.codes import (
    ALL_GROUPS,
    CODES,
    GROUPS,
    OTHER,
    OWASP_BY_ID,
    OWASP_TOP10,
    by_code,
    codes_in_owasp,
    group_for,
    resolve,
)
from core.codes.owasp import NO_OWASP, OWASP_EDITION
from worker.jobs.security.exposed import CANDIDATES
from worker.jobs.speed import CRUX_THRESHOLDS, LAB_THRESHOLDS

ROOT = Path(__file__).resolve().parents[1]

# Every code ever published, with the name it had. A new code is added here; an existing line
# never changes or goes away (reports, issues and MCP answers quote these codes).
FROZEN = {
    "SF-SEC-101": "HSTS header missing",
    "SF-SEC-102": "HSTS max-age too short",
    "SF-SEC-103": "Content security policy missing",
    "SF-SEC-104": "Content security policy lets untrusted scripts run",
    "SF-SEC-105": "Page can be framed (clickjacking)",
    "SF-SEC-106": "X-Content-Type-Options missing",
    "SF-SEC-107": "Referrer-Policy missing",
    "SF-SEC-108": "Server version shown in headers",
    "SF-SEC-109": "Permissions-Policy missing",
    "SF-SEC-110": "Mozilla Observatory grade",
    "SF-SEC-199": "Other header finding",
    "SF-SEC-201": "Page not served over HTTPS",
    "SF-SEC-202": "http doesn't redirect to https",
    "SF-SEC-203": "Weak TLS setup",
    "SF-SEC-204": "Certificate not valid",
    "SF-SEC-205": "Certificate expires soon",
    "SF-SEC-206": "Mixed content",
    "SF-SEC-299": "Other encryption finding",
    "SF-SEC-301": "No web firewall in front",
    "SF-SEC-302": "Risky ports open",
    "SF-SEC-303": "Known vulnerabilities on the host",
    "SF-SEC-304": "Subdomains found",
    "SF-SEC-305": "Test or staging host is public",
    "SF-SEC-306": "Test or staging host named in records",
    "SF-SEC-307": "Nuclei template matched",
    "SF-SEC-308": "Subdomain can be taken over",
    "SF-SEC-309": "Subdomain points at a name that doesn't exist",
    "SF-SEC-311": "Name shows the server behind the CDN",
    "SF-SEC-399": "Other hosting finding",
    "SF-SEC-401": "New third-party script",
    "SF-SEC-402": "Third-party script on a sensitive page",
    "SF-SEC-403": "Outdated JavaScript library",
    "SF-SEC-499": "Other script finding",
    "SF-SEC-501": "Cookie flags missing",
    "SF-SEC-502": "Third-party cookies before consent",
    "SF-SEC-503": "Sensitive data in browser storage",
    "SF-SEC-504": "Data sent outside the EU",
    "SF-SEC-505": "Personal data sent to an advertising company",
    "SF-SEC-506": "Data still sent after the visitor said no",
    "SF-SEC-507": "Data sent before any consent choice",
    "SF-SEC-508": "User ID or email inside a page address sent to a third party",
    "SF-SEC-599": "Other privacy finding",
    "SF-SEC-701": "Dependency with known vulnerabilities",
    "SF-SEC-702": "Secret in the code or git history",
    "SF-SEC-703": "Risky configuration in the repo",
    "SF-SEC-799": "Other code finding",
    "SF-SEC-801": "Workflow runs untrusted text as code",
    "SF-SEC-802": "Workflow runs on a risky trigger",
    "SF-SEC-803": "Workflow check can be bypassed",
    "SF-SEC-804": "Workflow has more access than it needs",
    "SF-SEC-805": "Workflow can leak a credential",
    "SF-SEC-806": "Action or tool not pinned",
    "SF-SEC-807": "Build cache can be poisoned",
    "SF-SEC-793": "Folder contents listed to visitors",
    "SF-SEC-794": "Uploads stored without a check of their type",
    "SF-SEC-899": "Other workflow finding",
    "SF-EXP-601": "Mobile build can be debugged",
    "SF-EXP-602": "Mobile build signed with the debug certificate",
    "SF-EXP-603": "App data can be backed up off the phone",
    "SF-EXP-604": "Mobile build allows plain http",
    "SF-EXP-605": "Mobile build trusts certificates added on the phone",
    "SF-EXP-606": "Part of the app is open to other apps",
    "SF-EXP-607": "App link another app can claim",
    "SF-EXP-608": "Sensitive permissions in the mobile build",
    "SF-EXP-609": "Source map shipped in the mobile build",
    "SF-EXP-610": "Development or staging address in the mobile build",
    "SF-EXP-611": "Plain http address in the mobile build",
    "SF-EXP-612": "Secret key in the mobile build",
    "SF-EXP-613": "Public key in the mobile build",
    "SF-EXP-620": "iOS build allows plain http",
    "SF-EXP-621": "iOS build made with a development profile",
    "SF-EXP-622": "iOS link scheme another app can claim",
    "SF-EXP-623": "iOS permission reason missing or too short",
    "SF-EXP-699": "Other mobile build finding",
    "SF-SEC-601": "SQL injection",
    "SF-SEC-602": "Cross-site scripting (reflected)",
    "SF-SEC-603": "Any website can read responses (CORS)",
    "SF-SEC-604": "Cross-site scripting (stored)",
    "SF-SEC-605": "Path traversal",
    "SF-SEC-606": "Open redirect",
    "SF-SEC-607": "Command injection",
    "SF-SEC-608": "Remote file inclusion",
    "SF-SEC-609": "XML external entities (XXE)",
    "SF-SEC-610": "Cross-site scripting (DOM)",
    "SF-SEC-611": "Form without anti-CSRF token",
    "SF-SEC-612": "CRLF injection",
    "SF-SEC-613": "Server-side code injection",
    "SF-SEC-614": "Server-side include",
    "SF-SEC-615": "Directory listing",
    "SF-SEC-616": "Source code disclosure",
    "SF-SEC-617": ".env file readable",
    "SF-SEC-618": "Backup file readable",
    "SF-SEC-619": "Cloud metadata reachable",
    "SF-SEC-620": "CSP weakness (ZAP)",
    "SF-SEC-621": "CSP header missing (ZAP)",
    "SF-SEC-622": "Clickjacking header missing (ZAP)",
    "SF-SEC-623": "X-Content-Type-Options missing (ZAP)",
    "SF-SEC-624": "HSTS missing (ZAP)",
    "SF-SEC-625": "Server version in header (ZAP)",
    "SF-SEC-626": "X-Powered-By header (ZAP)",
    "SF-SEC-627": "Permissions-Policy missing (ZAP)",
    "SF-SEC-628": "Cookie without HttpOnly (ZAP)",
    "SF-SEC-629": "Cookie without Secure (ZAP)",
    "SF-SEC-630": "Cookie without SameSite (ZAP)",
    "SF-SEC-631": "Script loaded from another domain",
    "SF-SEC-632": "Vulnerable JS library (ZAP)",
    "SF-SEC-633": "Cache-control to re-examine",
    "SF-SEC-634": "Cacheable content",
    "SF-SEC-635": "User-controlled HTML attribute",
    "SF-SEC-636": "Error details shown to visitors",
    "SF-SEC-637": "Debug error messages",
    "SF-SEC-638": "Sensitive data in the URL",
    "SF-SEC-639": "Personal data in a response",
    "SF-SEC-640": "Timestamp disclosure",
    "SF-SEC-641": "Suspicious comments",
    "SF-SEC-642": "Base64 data in a response",
    "SF-SEC-643": "Hash in a response",
    "SF-SEC-644": "Modern web application",
    "SF-SEC-645": "Session token in a response",
    "SF-SEC-646": "Dangerous JavaScript functions",
    "SF-SEC-647": "Big redirect",
    "SF-SEC-648": "Weak authentication method",
    "SF-SEC-649": "ELMAH log readable",
    "SF-SEC-650": ".htaccess readable",
    "SF-SEC-651": "Spring Actuator readable",
    "SF-SEC-652": "Hidden file found",
    "SF-SEC-653": "Shellshock",
    "SF-SEC-654": "Session ID in URL",
    "SF-SEC-655": "Private IP address disclosed",
    "SF-SEC-656": "Information disclosure in referrer",
    "SF-SEC-657": "HTTP only site",
    "SF-SEC-658": "Insecure HTTP method allowed",
    "SF-SEC-659": "Secure page served over HTTP",
    "SF-SEC-681": "API endpoint misbehaves under test",
    "SF-SEC-682": "Known-exploited hole on the live site",
    "SF-SEC-699": "Other ZAP rule",
    "SF-EXP-101": "Public source maps",
    "SF-EXP-102": "Readable, unminified bundles",
    "SF-EXP-103": "Development build in production",
    "SF-EXP-104": "Git repository readable",
    "SF-EXP-105": "Git config readable",
    "SF-EXP-106": "Subversion folder readable",
    "SF-EXP-107": "Signing or secret logic in the browser",
    "SF-EXP-201": "Private-looking routes named in your JavaScript",
    "SF-EXP-202": "Internal or staging addresses in your JavaScript",
    "SF-EXP-203": "GraphQL introspection on",
    "SF-EXP-204": "API description public",
    "SF-EXP-205": "Debug pages reachable",
    "SF-EXP-206": "Stack traces in error answers",
    "SF-EXP-207": "API answers with more data than the page shows",
    "SF-EXP-208": "API calls aren't rate limited",
    "SF-EXP-209": "WebMCP tools declared",
    "SF-EXP-210": "Server status page readable",
    "SF-EXP-211": "PHP info page readable",
    "SF-EXP-212": "Firebase database address in scripts",
    "SF-EXP-213": "Supabase tables readable without login",
    "SF-EXP-214": "Public storage buckets",
    "SF-EXP-301": "Secret key in public JavaScript",
    "SF-EXP-302": "Token in public JavaScript",
    "SF-EXP-303": "Supabase anon key",
    "SF-EXP-304": "Secret key in the page",
    "SF-EXP-305": "Tokens in the page",
    "SF-EXP-306": "Public keys in the page",
    "SF-EXP-307": "Environment file readable",
    "SF-EXP-308": "Config backup readable",
    "SF-EXP-401": "HTML comments with internal notes",
    "SF-EXP-402": "Developer comments left in shipped scripts",
    "SF-EXP-403": "Generator version tag",
    "SF-EXP-404": "Revealing tags in the page head",
    "SF-EXP-405": "Debug state in the page",
    "SF-EXP-406": "Extra data in the page's initial state",
    "SF-EXP-407": "Client view state",
    "SF-EXP-408": "Hidden admin controls in the page",
    "SF-EXP-409": "Values the browser could change",
    "SF-EXP-410": "Suspicious links",
    "SF-EXP-411": "Backups, dumps, logs or settings files",
    "SF-EXP-412": "Backup archive readable",
    "SF-EXP-413": "Database dump readable",
    "SF-EXP-414": "Folder listing file (.DS_Store)",
    "SF-EXP-499": "Other leftover",
    "SF-EXP-501": "One account can read another account's data",
    "SF-EXP-502": "An account's data is served without signing in",
    "SF-EXP-503": "Another account gets the same answer (worth a look)",
    "SF-EXP-504": "One account's pages receive another account's details",
    "SF-SPD-101": "Main thread blocked too long",
    "SF-SPD-102": "Layout shifts while loading",
    "SF-SPD-103": "HTML sent uncompressed",
    "SF-SPD-104": "Largest content appears slowly",
    "SF-SPD-105": "Redirects before the page",
    "SF-SPD-110": "Unused JavaScript",
    "SF-SPD-111": "Unused CSS",
    "SF-SPD-112": "Render-blocking resources",
    "SF-SPD-113": "Images not optimised",
    "SF-SPD-114": "Images larger than shown",
    "SF-SPD-115": "Offscreen images loaded early",
    "SF-SPD-116": "Unminified JavaScript",
    "SF-SPD-117": "Unminified CSS",
    "SF-SPD-118": "Text not compressed",
    "SF-SPD-119": "Slow server response",
    "SF-SPD-120": "Multiple page redirects",
    "SF-SPD-121": "Animated GIFs",
    "SF-SPD-122": "Duplicated JavaScript",
    "SF-SPD-123": "Legacy JavaScript",
    "SF-SPD-124": "Short cache lifetimes",
    "SF-SPD-125": "Page too heavy",
    "SF-SPD-126": "Too many page elements",
    "SF-SPD-127": "Long script run time",
    "SF-SPD-128": "Text invisible while fonts load",
    "SF-SPD-129": "Third-party code slows the page",
    "SF-SPD-130": "Missing preconnect",
    "SF-SPD-131": "Main image found late or lazy-loaded",
    "SF-SPD-132": "Layout shift causes",
    "SF-SPD-133": "Long request chains",
    "SF-SPD-134": "Forced reflow",
    "SF-SPD-199": "Other performance audit",
    "SF-SPD-201": "Images without alt text",
    "SF-SPD-202": "Links without a name",
    "SF-SPD-203": "Buttons without a name",
    "SF-SPD-204": "Form fields without labels",
    "SF-SPD-205": "Page has no language set",
    "SF-SPD-206": "Page has no title",
    "SF-SPD-207": "Text with too little contrast",
    "SF-SPD-208": "Headings out of order",
    "SF-SPD-209": "Zoom disabled",
    "SF-SPD-210": "ARIA attributes used wrongly",
    "SF-SPD-211": "Lists built wrongly",
    "SF-SPD-212": "Tab order changed",
    "SF-SPD-213": "Frames without a title",
    "SF-SPD-214": "Touch targets too small",
    "SF-SPD-215": "No main landmark",
    "SF-SPD-216": "Links only told apart by colour",
    "SF-SPD-217": "Duplicate ids",
    "SF-SPD-218": "Tables built wrongly",
    "SF-SPD-219": "Skip link broken",
    "SF-SPD-299": "Other accessibility audit",
    "SF-SPD-301": "Not every request uses HTTPS",
    "SF-SPD-302": "Asks for location on load",
    "SF-SPD-303": "Asks for notifications on load",
    "SF-SPD-304": "Pasting into fields blocked",
    "SF-SPD-305": "Errors in the browser console",
    "SF-SPD-306": "Issues in the browser's Issues panel",
    "SF-SPD-307": "Deprecated browser APIs",
    "SF-SPD-308": "Images shown at the wrong ratio",
    "SF-SPD-309": "Images too low-resolution",
    "SF-SPD-310": "Missing doctype",
    "SF-SPD-311": "Character set not declared",
    "SF-SPD-312": "Third-party cookies",
    "SF-SPD-313": "Broken source maps",
    "SF-SPD-399": "Other best-practice audit",
    "SF-SPD-401": "Real visitors: slow largest content",
    "SF-SPD-402": "Real visitors: slow to respond",
    "SF-SPD-403": "Real visitors: layout shifts",
    "SF-SPD-499": "Other real-visitor number",
    "SF-SPD-501": "Host firewall blocked the load test",
    "SF-SPD-502": "Slow or failing under load",
    "SF-SPD-599": "Other load test finding",
    "SF-EML-101": "No SPF record",
    "SF-EML-102": "No DMARC record",
    "SF-EML-103": "DMARC in watch-only mode (p=none)",
    "SF-EML-104": "SPF allows any server (+all)",
    "SF-EML-105": "SPF has no ending rule",
    "SF-EML-106": "SPF is neutral (?all)",
    "SF-EML-107": "More than one SPF record",
    "SF-EML-108": "SPF needs too many DNS lookups",
    "SF-EML-109": "No DKIM key found",
    "SF-EML-110": "DMARC sends no reports",
    "SF-EML-111": "No MTA-STS",
    "SF-EML-199": "Other email finding",
    "SF-EML-201": "Domain expires soon",
    "SF-EML-202": "Look-alike domains registered",
    "SF-EML-299": "Other domain finding",
    "SF-SEC-099": "Other security finding",
    "SF-EXP-099": "Other exposure finding",
    "SF-SPD-099": "Other speed finding",
    "SF-EML-099": "Other email or domain finding",
    "SF-SEC-704": "SQL built from strings",
    "SF-SEC-705": "Code run from a string or unsafe loading",
    "SF-SEC-706": "Shell command built from input",
    "SF-SEC-707": "Weak hashing or encryption",
    "SF-SEC-708": "Certificate checks turned off",
    "SF-SEC-709": "Password written in the code",
    "SF-SEC-710": "HTML output not escaped",
    "SF-SEC-711": "Other risky code pattern",
    "SF-SEC-404": "Outdated library with a hole attackers are using",
    "SF-SEC-712": "Dependency with a vulnerability attackers are using",
    "SF-SEC-713": "Malicious package in dependencies",
    "SF-SEC-714": "Dependency under a copyleft licence",
    "SF-SEC-715": "Dependency under a weak copyleft licence",
    "SF-SEC-716": "Outgoing request to an address from input",
    "SF-SEC-717": "File path built from input",
    "SF-SEC-718": "Key written in an agent config file",
    "SF-SEC-719": "MCP server started without a fixed version",
    "SF-SEC-720": "MCP server reached over plain http",
    "SF-SEC-721": "Supabase table without row-level security, in your code",
    "SF-SEC-722": "Supabase table with row-level security but no policy, in your code",
    "SF-SEC-723": "Supabase policy open to everyone, in your code",
    "SF-SEC-724": "Supabase service_role key in browser code, in your code",
    "SF-SEC-725": "Paid or private route with no login check",
    "SF-SEC-726": "Payment webhook without a signature check",
    "SF-SEC-727": "Login route without a rate limit",
    "SF-SEC-728": "Secret in a value built into the mobile app",
    "SF-SEC-729": "Google or Firebase key in the app's config files",
    "SF-SEC-730": "Sign-in token kept in unencrypted app storage",
    "SF-SEC-731": "Mobile app allows plain http",
    "SF-SEC-732": "Debug or development setting in the release build",
    "SF-SEC-733": "Web view runs JavaScript from outside input",
    "SF-SEC-734": "Over-the-air updates without code signing",
    "SF-SEC-735": "Template built from input",
    "SF-SEC-736": "XML parser loads outside entities",
    "SF-SEC-737": "Database query object built from input",
    "SF-SEC-738": "Sign-in token checks switched off or weak",
    "SF-SEC-739": "Cross-site request check switched off",
    "SF-SEC-740": "Every field of a record writable from a request",
    "SF-SEC-741": "Archive unpacked without checking its file names",
    "SF-SEC-742": "Redirect to an address from input",
    "SF-SEC-743": "App data can be backed up off the phone, in your code",
    "SF-SEC-744": "Part of the app is open to other apps, in your code",
    "SF-SEC-745": "Secret written to the phone's log",
    "SF-SEC-746": "File open to every app on the phone",
    "SF-SEC-747": "SQL built from strings in the app's own database",
    "SF-SEC-748": "Web view can reach the app's files or code",
    "SF-SEC-749": "Encryption key written in the app's code",
    "SF-SEC-750": "Privileged database function with no fixed search path, in your code",
    "SF-SEC-751": "Visitors can run a privileged database function, in your code",
    "SF-SEC-752": "View shows a protected table without its row-level security, in your code",
    "SF-SEC-753": "Policy trusts data users can edit, in your code",
    "SF-SEC-754": "Visitors may change a table that has no row-level security, in your code",
    "SF-SEC-755": "Role that skips row-level security, in your code",
    "SF-SEC-756": "Database function builds SQL from its own input",
    "SF-SEC-757": "Text from outside copied into a fixed-size buffer in the app's native code",
    "SF-SEC-760": "Guessable random numbers used for a secret",
    "SF-SEC-761": "Cookie protections switched off",
    "SF-SEC-762": "Any website may call the app as the signed-in visitor",
    "SF-SEC-763": "Developer error page left on",
    "SF-SEC-770": "Contract sends money before it updates its own records",
    "SF-SEC-771": "Contract function anyone can call moves money or takes control",
    "SF-SEC-772": "Contract ignores whether a payment or call failed",
    "SF-SEC-773": "Contract arithmetic can wrap around",
    "SF-SEC-774": "Salesforce records read or changed without the user's access rules",
    "SF-SEC-781": "Agent tool fetches any address the model gives it",
    "SF-SEC-780": "Copied JavaScript library with known holes",
    "SF-SEC-785": "Keychain item readable while the phone is locked",
    "SF-SEC-786": "App accepts any server certificate",
    "SF-SEC-787": "Weak hashing or encryption in the app",
    "SF-SEC-788": "Guessable random numbers for a secret in the app",
    "SF-SEC-789": "Link into the app used without a check",
    "SF-SEC-790": "Secret copied to the clipboard",
    "SF-SEC-791": "Saved objects read back without type checks",
    "SF-SEC-792": "Face ID or Touch ID check that unlocks nothing",
    "SF-CLD-912": "Key inside the base image",
    "SF-CLD-913": "Risky setting in the base image",
    "SF-SEC-901": "App lets people sign up but shows no way to delete the account",
    "SF-SEC-902": "Third-party sign-in without Sign in with Apple",
    "SF-SEC-903": "iOS permission used without a purpose text",
    "SF-SEC-904": "iOS project without a privacy manifest",
    "SF-SEC-905": "Tracking or ads library without a tracking prompt",
    "SF-SEC-906": "Android target level below Google Play's minimum",
    "SF-SEC-111": "Any site can read logged-in answers (CORS)",
    "SF-SEC-112": "CORS sends * with credentials",
    "SF-SEC-113": "CORS trusts the null origin",
    "SF-SEC-114": "CORS echoes any origin",
    "SF-SEC-310": "Admin panel open to the internet",
    "SF-EML-112": "MTA-STS policy file is broken",
    "SF-EML-113": "MTA-STS not enforced",
    "SF-EML-114": "No TLS-RPT record",
    "SF-EML-121": "Unknown servers send mail as your domain",
    "SF-EML-122": "A service you use fails DMARC",
    "SF-EML-123": "A service signs mail with its own DKIM key",
    "SF-EML-203": "No CAA record",
    "SF-EML-204": "DNSSEC not turned on",
    "SF-THR-101": "Known hole in an app's package",
    "SF-THR-102": "Known hole in a frontend library",
    "SF-THR-103": "Known hole in a server package",
    "SF-THR-201": "Malicious package",
    "SF-THR-301": "Product name matches, version unknown",
    "SF-THR-401": "Serious threat, not on your stack",
    "SF-CLD-101": "Hetzner server has no firewall",
    "SF-CLD-102": "Hetzner firewall opens a risky port to everyone",
    "SF-CLD-103": "Hetzner firewall applied to nothing",
    "SF-CLD-201": "Droplet has no firewall",
    "SF-CLD-202": "Firewall lets anyone reach every port",
    "SF-CLD-203": "DigitalOcean firewall opens a risky port to everyone",
    "SF-CLD-204": "DigitalOcean firewall applied to nothing",
    "SF-CLD-301": "Cloudflare SSL mode doesn't encrypt to your server",
    "SF-CLD-302": "Cloudflare doesn't force HTTPS",
    "SF-CLD-303": "Cloudflare still allows old TLS",
    "SF-CLD-304": "DNS record shows the address behind Cloudflare",
    "SF-CLD-401": "Vercel previews are public",
    "SF-CLD-402": "Pull requests from forks deploy without approval",
    "SF-CLD-403": "Vercel directory listing is on",
    "SF-CLD-501": "Public table without row level security",
    "SF-CLD-502": "Policies written but row level security off",
    "SF-CLD-503": "Row level security on with no policy",
    "SF-CLD-504": "Sensitive columns readable through the API",
    "SF-CLD-505": "View exposes your auth users",
    "SF-CLD-506": "View runs with its creator's rights",
    "SF-CLD-507": "Policy trusts data users can edit",
    "SF-CLD-508": "Policy that always says yes",
    "SF-CLD-509": "Visitors can run a privileged function",
    "SF-CLD-510": "Any user can run a privileged function",
    "SF-CLD-511": "Function with no fixed search path",
    "SF-CLD-512": "Queue open through the API",
    "SF-CLD-513": "Materialized view readable through the API",
    "SF-CLD-514": "Foreign table readable through the API",
    "SF-CLD-515": "Public bucket lets anyone list its files",
    "SF-CLD-516": "Table names visible to anyone over GraphQL",
    "SF-CLD-517": "Table names visible to any user over GraphQL",
    "SF-CLD-518": "Extension installed in the public schema",
    "SF-CLD-519": "Extension behind its default version",
    "SF-CLD-520": "Column type blocks Postgres upgrades",
    "SF-CLD-521": "Foreign key blocks Supabase Auth upgrades",
    "SF-CLD-522": "Anonymous sign-ins may reach user data",
    "SF-CLD-523": "Leaked password protection is off",
    "SF-CLD-524": "Too few multi-factor options",
    "SF-CLD-599": "Other Supabase advisor",
    "SF-SRV-101": "Risky service open to the internet",
    "SF-SRV-102": "Port reachable from outside",
    "SF-SRV-103": "Unexpected port open",
    "SF-SRV-104": "Port open on IPv6 but not on IPv4",
    "SF-SRV-105": "Site answers on the server's bare IP",
    "SF-SRV-201": "SSH accepts password logins",
    "SF-SRV-202": "SSH offers weak key exchange algorithms",
    "SF-SRV-203": "SSH offers weak host key algorithms",
    "SF-SRV-204": "SSH offers weak cipher algorithms",
    "SF-SRV-205": "SSH offers weak MAC algorithms",
    "SF-SRV-206": "SSH version matches known CVEs",
    "SF-SRV-207": "SSH host key changed",
    "SF-SRV-208": "New SSH key can log in",
    "SF-SRV-301": "Another account has full root rights",
    "SF-SRV-302": "Accounts with an empty password",
    "SF-SRV-303": "sudo works without a password",
    "SF-SRV-304": "Accounts in the docker group can become root",
    "SF-SRV-401": "Containers run privileged",
    "SF-SRV-402": "Containers can reach the Docker socket",
    "SF-SRV-403": "Containers have the host's whole disk mounted",
    "SF-SRV-404": "Containers have powerful Linux capabilities",
    "SF-SRV-405": "Containers keep restarting",
    "SF-SRV-406": "Containers were killed for using too much memory",
    "SF-SRV-407": "Containers share the host's network",
    "SF-SRV-408": "Containers can see the host's processes",
    "SF-SRV-409": "Containers run as root",
    "SF-SRV-410": "Containers have no memory cap",
    "SF-SRV-411": "Container logs grow without limit",
    "SF-SRV-501": "The server needs a reboot",
    "SF-SRV-502": "System past or near its end of support",
    "SF-SRV-503": "Package with a security fix waiting",
    "SF-SRV-504": "More packages with lesser fixes",
    "SF-SRV-601": "Disk nearly full",
    "SF-SRV-602": "Memory running out",
    "SF-SRV-603": "Out of memory since the last boot",
    "SF-SRV-604": "CPU load",
    "SF-SRV-701": "System files changed since the last audit",
    "SF-SRV-702": "Lynis hardening advice",
    "SF-UPT-101": "App is down",
    "SF-CLD-305": "No managed WAF rules on a Cloudflare zone",
    "SF-CLD-306": "DNS record goes around Cloudflare",
    "SF-CLD-307": "No Cloudflare rate limiting rule",
    "SF-CLD-308": "Bot Fight Mode is off",
    "SF-CLD-309": "DNSSEC is off",
    "SF-CLD-310": "Cloudflare security level is low",
    "SF-CLD-311": "Cloudflare doesn't send HSTS",
    "SF-CLD-104": "Hetzner server has backups off",
    "SF-CLD-105": "Hetzner volume isn't backed up",
    "SF-CLD-106": "Hetzner server's newest snapshot is old",
    "SF-CLD-205": "Droplet has backups off",
    "SF-CLD-206": "Droplet's newest snapshot is old",
    "SF-CLD-525": "Supabase database has no recent backup",
    "SF-CLD-601": "Default branch isn't protected",
    "SF-CLD-602": "Dependabot alerts are off",
    "SF-CLD-603": "Dependabot security updates are off",
    "SF-CLD-604": "Secret scanning is off on a public repo",
    "SF-CLD-605": "Push protection is off",
    "SF-CLD-606": "Code scanning isn't set up",
    "SF-CLD-107": "Hetzner load balancer answers plain HTTP",
    "SF-CLD-108": "Hetzner resource has no delete protection",
    "SF-CLD-109": "Hetzner primary IP is assigned to nothing",
    "SF-CLD-207": "DigitalOcean database has no trusted sources",
    "SF-CLD-208": "DigitalOcean load balancer answers plain HTTP",
    "SF-CLD-209": "Kubernetes cluster doesn't upgrade by itself",
    "SF-CLD-210": "Kubernetes control plane is open to everyone",
    "SF-CLD-211": "Space lists its files to anyone",
    "SF-CLD-212": "DigitalOcean reserved IP is assigned to nothing",
    "SF-CLD-213": "DigitalOcean volume is attached to nothing",
    "SF-CLD-312": "R2 bucket is public",
    "SF-CLD-526": "Supabase storage bucket is public",
    "SF-CLD-527": "Supabase database accepts connections from any address",
    "SF-CLD-528": "Supabase database doesn't enforce SSL",
    "SF-CLD-313": "Cloudflare member logs in without 2FA",
    "SF-CLD-314": "Cloudflare API tokens are old or unused",
    "SF-CLD-404": "Vercel marked an access token as leaked",
    "SF-CLD-405": "Domain on Vercel is about to run out",
    "SF-CLD-406": "Domain isn't verified on Vercel",
    "SF-CLD-407": "Vercel firewall is off",
    "SF-CLD-408": "New Vercel projects start with public previews",
    "SF-CLD-529": "Supabase member logs in without MFA",
    "SF-CLD-530": "Supabase sign-ups skip email confirmation",
    "SF-CLD-531": "Supabase allows short passwords",
    "SF-CLD-532": "Supabase doesn't check passwords against known leaks",
    "SF-CLD-533": "Supabase sign-up and login have no captcha",
    "SF-CLD-701": "Address in a hosting account isn't an app in SecFlash",
    "SF-CLD-801": "Hosting config lets any site read responses",
    "SF-CLD-802": "Key written into a hosting config file",
    "SF-CLD-803": "Fly app answers plain http",
    "SF-CLD-804": "Render database accepts connections from any address",
    "SF-CLD-805": "Scheduled route anyone can call",
    "SF-CLD-901": "Base image has no fixed version",
    "SF-CLD-902": "Container runs as root",
    "SF-CLD-903": "Key written into a Dockerfile",
    "SF-CLD-904": "Dockerfile downloads a file with ADD",
    "SF-CLD-905": "Container has no health check",
    "SF-CLD-906": "Compose service runs privileged",
    "SF-CLD-907": "Compose service mounts the Docker socket",
    "SF-CLD-908": "Compose publishes a database port to every address",
    "SF-CLD-909": "Compose service has no memory limit",
    "SF-CLD-910": "Compose image has no fixed version",
    "SF-CLD-911": "Base image has packages with known holes",
    "SF-CLD-099": "Other hosting finding",
    "SF-SRV-099": "Other server finding",
    "SF-UPT-099": "Other uptime finding",
    "SF-DET-101": "New SSH key can log in",
    "SF-DET-102": "Account with root's user ID",
    "SF-DET-103": "New account",
    "SF-DET-104": "Account changed",
    "SF-DET-105": "Account joined an admin group",
    "SF-DET-106": "Sudo rules changed",
    "SF-DET-107": "Login rules (PAM) changed",
    "SF-DET-201": "Cron job added or changed",
    "SF-DET-202": "Systemd service added or changed",
    "SF-DET-203": "Systemd timer added or changed",
    "SF-DET-204": "Library preloaded into every program",
    "SF-DET-301": "New listening port",
    "SF-DET-401": "Many failed SSH logins from one address",
    "SF-DET-402": "SSH logins tried for many user names",
    "SF-DET-403": "SSH login from a new address",
    "SF-DET-404": "Root login from a new address",
    "SF-DET-405": "SSH login after many failed tries",
    "SF-DET-406": "Log file got shorter",
    "SF-DET-407": "Root login from a new address with a known key",
    "SF-DET-501": "Process pinning the CPU",
    "SF-DET-502": "Far more data sent than usual",
    "SF-DET-503": "New long-lived outbound connection",
    "SF-DET-504": "New outbound SSH connection",
    "SF-DET-099": "Other detection",
    "SF-CLD-011": "Netlify site doesn't force HTTPS",
    "SF-CLD-021": "Render Postgres database accepts connections from any address",
    "SF-CLD-022": "Render Key Value instance accepts connections from any address",
    "SF-CLD-031": "Fly.io app answers plain HTTP without a redirect",
    "SF-CLD-041": "Railway database is reachable from the internet",
    "SF-CLD-051": "Firebase rules let anyone read or write everything",
    "SF-CLD-052": "Firebase test rules have run out",
    "SF-CLD-053": "Firebase anonymous sign-in is on",
    "SF-CLD-054": "Firebase email enumeration protection is off",
    "SF-DET-601": "New form sends passwords or card details to another site",
    "SF-DET-602": "New form asks for a password or card details",
    "SF-DET-603": "Script from a host never seen on this site",
    "SF-DET-604": "Page no longer looks like the same site",
    "SF-DET-605": "Page sends every visitor to another site",
    "SF-DET-606": 'Page says "hacked by" at the top',
    "SF-DET-607": "Page looks like another brand's sign-in page",
    "SF-DET-608": "Page is a full-size frame showing another site",
    "SF-DET-609": "Page forwards visitors to another site (meta refresh)",
    "SF-DET-610": "Address is on a list of malware addresses",
    # New checks of 2026-11-27 (branch work/new-checks): CSP Evaluator, HSTS preload, tlsx,
    # picklescan, poutine, the MCP tool text rules.
    "SF-SEC-115": "Content security policy allows a host that lets scripts around it",
    "SF-SEC-116": "Content security policy has gaps",
    "SF-SEC-117": "Content security policy has mistakes browsers skip",
    "SF-SEC-118": "Domain not on the browsers' HTTPS-only list",
    "SF-SEC-207": "Old TLS versions switched on",
    "SF-SEC-208": "Weak ciphers allowed",
    "SF-SEC-775": "Model file runs code when loaded",
    "SF-SEC-776": "Model file loads code from outside the known-safe list",
    "SF-SEC-777": "MCP tool text hides instructions for the agent",
    "SF-SEC-778": "MCP tool text asks for data to be collected or sent away",
    "SF-SEC-779": "MCP tool text slips in commands or scripts",
    "SF-SEC-808": "Pipeline runs untrusted text as code",
    "SF-SEC-809": "Pipeline runs outside code with its secrets",
    "SF-SEC-810": "Pipeline debug logging is on",
    "SF-SEC-811": "Pipeline runs a downloaded script unchecked",
    "SF-SEC-898": "Other pipeline finding",
    # The malware watch (2026-11-27, branch work/malware-watch).
    "SF-DET-701": "Known malware in a watched folder",
    "SF-DET-702": "Known malware inside an archive in a watched folder",
    "SF-DET-703": "Unwanted program in a watched folder",
    # Coolify, Neon, Stripe and Tailscale accounts (2026-12-02, branch work/more-cloud).
    "SF-CLD-061": "Coolify database is reachable from the internet",
    "SF-CLD-062": "Coolify app is served over plain HTTP only",
    "SF-CLD-063": "Coolify app doesn't force HTTPS",
    "SF-CLD-064": "Coolify app passes its variables to the build as build arguments",
    "SF-CLD-065": "Coolify is behind its newest release",
    "SF-CLD-066": "Coolify database has no scheduled backup",
    "SF-CLD-071": "Neon project accepts connections from any address",
    "SF-CLD-072": "Neon default branch isn't protected",
    "SF-CLD-073": "Neon project keeps no restore history",
    "SF-CLD-074": "Neon logical replication is on",
    "SF-CLD-075": "Neon organization doesn't require two-factor",
    "SF-CLD-081": "Stripe webhook receives every event",
    "SF-CLD-082": "Stripe webhook is sent over plain HTTP",
    "SF-CLD-083": "Stripe test-mode webhook sends to an app in SecFlash",
    "SF-CLD-091": "Tailscale device key never expires",
    "SF-CLD-092": "Tailscale device hasn't been seen for 60 days",
    "SF-CLD-093": "Tailscale device key has expired",
    "SF-CLD-094": "Tailscale policy lets every device reach every port",
    "SF-CLD-095": "Reusable Tailscale auth key",
}


def test_codes_are_frozen() -> None:
    now = {c.code: c.name for c in CODES}
    for code, name in FROZEN.items():
        assert code in now, f"{code} was removed: codes are never removed or reused"
        assert now[code] == name, f"{code} changed meaning ({name!r} -> {now[code]!r})"
    new = sorted(set(now) - set(FROZEN))
    assert not new, f"add the new codes to FROZEN: {new}"


def test_threat_codes_stay_out_of_the_report_groups() -> None:
    """Threats have their own page: a report never gets a fifth tab or score for them."""
    assert [g.code for g in GROUPS] == ["SEC", "EXP", "SPD", "EML"]
    for check_id, code in (
        ("threat.package", "SF-THR-101"),
        ("threat.frontend", "SF-THR-102"),
        ("threat.server", "SF-THR-103"),
        ("threat.malicious", "SF-THR-201"),
        ("threat.product", "SF-THR-301"),
        ("threat.watching", "SF-THR-401"),
    ):
        found = resolve(check_id)
        assert found is not None and found.code == code
        assert group_for(found).name == "Threats"


def test_code_shape_and_groups() -> None:
    group_codes = {g.code for g in ALL_GROUPS}
    for c in CODES:
        assert re.fullmatch(r"SF-(SEC|EXP|SPD|EML|THR|CLD|SRV|UPT|DET)-\d{3}", c.code), c.code
        assert c.group_code in group_codes
        g = group_for(c)
        assert c.subgroup == 0 or c.subgroup in {s.number for s in g.subgroups}, c.code
        if c.same_as:
            assert by_code(c.same_as) is not None, c.code
        if c.preset:
            assert c.preset.why and c.preset.steps, c.code


def _emitted() -> tuple[set[str], set[str]]:
    """(exact check_ids, check_id prefixes) the worker and api can emit, read from the sources."""
    exact: set[str] = set()
    prefixes: set[str] = set()
    for path in [*(ROOT / "worker").rglob("*.py"), *(ROOT / "api" / "app").rglob("*.py")]:
        text = path.read_text(encoding="utf-8")
        exact |= set(re.findall(r'check_id\s*=\s*"([a-z0-9_.\-]+)"', text))
        prefixes |= {
            p for p in re.findall(r'check_id\s*=\s*f"([a-z0-9_.\-]+)\{', text) if p.endswith(".")
        }
        if path.name == "headers.py":
            exact |= {f"headers.{c}" for c in re.findall(r'_sec\(\s*"([a-z_]+)"', text)}
        if path.name == "email_dns.py":
            exact |= {f"email.{c}" for c in re.findall(r'_f\(\s*"([a-z_]+)"', text)}
        if path.name in ("cors.py", "dns_hygiene.py"):
            exact |= set(re.findall(r'"((?:cors|dns|email)\.[a-z_]+)"', text))
        if "re_exposure" in path.parts:
            exact |= set(re.findall(r'"(re\.[a-z_]+)"', text))
    exact |= {"exposed." + re.sub(r"[^A-Za-z0-9]+", "_", p).strip("_") for p, *_ in CANDIDATES}
    exact |= {f"speed.{k.removesuffix('_ms')}" for k in LAB_THRESHOLDS}
    exact |= {f"crux.{k}" for k in CRUX_THRESHOLDS}
    exact |= {"lookalike.none", "lookalike.registered"}  # f"{SOURCE}.none"
    return exact, prefixes


def test_every_emitted_check_id_has_a_code() -> None:
    exact, prefixes = _emitted()
    assert len(exact) > 80 and {"keys.", "zap.", "libs."} <= prefixes
    others = set(OTHER.values())
    # These two end in a word from a table; test_codes_outside_reports.py walks the tables.
    prefixes -= {"server.container.", "server.ssh_audit."}
    for cid in sorted(exact) + sorted(p + "something" for p in prefixes):
        assert resolve(cid) not in others, f"{cid} has no code of its own"


def test_mockup_codes() -> None:
    assert resolve("headers.csp_unsafe_inline").code == "SF-SEC-104"
    assert resolve("zap.10098").code == "SF-SEC-603"
    assert resolve("zap.10027").code == "SF-SEC-641"
    assert resolve("re.hidden_routes").code == "SF-EXP-201"
    assert resolve("re.comments_left").code == "SF-EXP-402"
    assert resolve("speed.lcp").code == "SF-SPD-104"
    assert resolve("speed.a11y.button-name").code == "SF-SPD-203"
    assert resolve("email.dmarc_none").code == "SF-EML-103"
    assert resolve("load.blocked_by_host").code == "SF-SPD-501"
    assert resolve("zap.10021").same_as == "SF-SEC-106"


def test_code_pattern_categories_have_codes() -> None:
    from worker.jobs.code_patterns import PREFIX
    from worker.jobs.code_patterns.rules import CATEGORIES, TOOLS

    codes = {cat: resolve(PREFIX + cat).code for cat in CATEGORIES}
    assert codes["sql"] == "SF-SEC-704" and codes["other"] == "SF-SEC-711"
    assert len(set(codes.values())) == len(CATEGORIES)  # one code per category
    assert all(r.category in CATEGORIES for rules in TOOLS.values() for r in rules.values())


def test_unknown_check_id_falls_back_and_never_raises() -> None:
    assert resolve("zap.99999").code == "SF-SEC-699"  # catch-all keeps the rule id
    assert resolve("speed.lh.brand-new-audit").code == "SF-SPD-199"
    assert resolve("brand.new", "email").code == "SF-EML-099"
    assert resolve("brand.new", "nonsense").code == "SF-SEC-099"
    assert resolve("re.brand_new").code == "SF-EXP-099"
    assert resolve("uptime.brand_new", "uptime").code == "SF-UPT-099"
    assert resolve("", "") is not None


def test_owasp_table() -> None:
    assert [c.id for c in OWASP_TOP10] == [f"A{n:02d}" for n in range(1, 11)]
    assert OWASP_BY_ID["A05"].name == "Injection"
    assert OWASP_BY_ID["A03"].label == f"A03:{OWASP_EDITION} Software Supply Chain Failures"
    for c in OWASP_TOP10:
        assert c.url.startswith("https://top10.owasp.org/") and c.id in c.url, c.id


def test_every_owasp_label_exists_and_cwes_are_numbers() -> None:
    for c in CODES:
        assert len(set(c.owasp)) == len(c.owasp), c.code
        for cid in c.owasp:
            assert cid in OWASP_BY_ID, f"{c.code}: unknown OWASP category {cid}"
        assert len(c.cwe) <= 2 and all(isinstance(n, int) and n > 0 for n in c.cwe), c.code
        assert not c.cwe or c.owasp, f"{c.code} has a CWE but no OWASP category"


def test_security_and_exposure_codes_have_owasp_or_a_reason() -> None:
    for c in CODES:
        if c.group_code not in ("SEC", "EXP"):
            continue
        if c.code in NO_OWASP:
            assert not c.owasp, f"{c.code} is labelled and also listed in NO_OWASP"
            assert NO_OWASP[c.code].strip(), c.code
        else:
            assert c.owasp, f"{c.code} needs an OWASP category or a reason in NO_OWASP"
    assert set(NO_OWASP) <= {c.code for c in CODES}


def test_owasp_repeats_and_lookups() -> None:
    # A ZAP rule that repeats one of our checks is the same row, so it has the same category.
    for c in CODES:
        if c.same_as:
            target = by_code(c.same_as)
            assert target is not None and c.owasp == target.owasp, c.code
    sqli = by_code("SF-SEC-601")
    assert sqli is not None and sqli.owasp == ("A05",) and sqli.cwe == (89,)
    injection = codes_in_owasp(["a05"])
    assert {"SF-SEC-601", "SF-SEC-704"} <= injection and "SF-SEC-101" not in injection
    assert not codes_in_owasp(["A99"])
