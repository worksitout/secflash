"""SF codes for the look-only checks added on 2026-10-30: CORS (SF-SEC-111 to 114, under Security
headers), admin panels open to the internet (SF-SEC-310, Firewall and hosting), and DNS hygiene
(SF-EML-112 to 114 for MTA-STS and TLS-RPT under Spoofing protection, SF-EML-203 and 204 for CAA
and DNSSEC under Domain), with our preset text, examples per stack and references.
Uses: core.codes.model, core.codes.stack_examples. Used by: core.codes.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import mdn_header, owasp_cs, rfc

CORS = ("cors",)
ADMIN = ("admin_panels",)
DNS = ("dns_hygiene",)

MDN_CORS = (
    "MDN: Cross-Origin Resource Sharing",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS",
)
WSTG_CORS = (
    "OWASP WSTG: Testing Cross Origin Resource Sharing",
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_"
    "Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing",
)
PORTSWIGGER_CORS = ("PortSwigger: CORS", "https://portswigger.net/web-security/cors")

# The same allow-list fix, per stack: only your own origins, credentials only where needed.
CORS_ALLOWLIST = (
    Snippet(
        "nginx",
        "map $http_origin $cors_origin {\n"
        '  default "";\n'
        '  "https://app.example.com" $http_origin;\n'
        "}\n"
        "server {\n"
        "  location /api/ {\n"
        "    # an empty value sends no header\n"
        "    add_header Access-Control-Allow-Origin $cors_origin always;\n"
        '    add_header Access-Control-Allow-Credentials "true" always;\n'
        '    add_header Vary "Origin" always;\n'
        "  }\n"
        "}",
    ),
    Snippet(
        "Express (cors)",
        'const cors = require("cors")\n'
        "app.use(cors({\n"
        '  origin: ["https://app.example.com"],\n'
        "  credentials: true,\n"
        "}))",
    ),
    Snippet(
        "Next.js",
        "// middleware.ts: only your own origin gets CORS headers\n"
        'import { NextResponse, type NextRequest } from "next/server"\n'
        'const ALLOWED = ["https://app.example.com"]\n'
        "export function middleware(req: NextRequest) {\n"
        "  const res = NextResponse.next()\n"
        '  const origin = req.headers.get("origin") ?? ""\n'
        "  if (ALLOWED.includes(origin)) {\n"
        '    res.headers.set("Access-Control-Allow-Origin", origin)\n'
        '    res.headers.set("Access-Control-Allow-Credentials", "true")\n'
        '    res.headers.set("Vary", "Origin")\n'
        "  }\n"
        "  return res\n"
        "}\n"
        'export const config = { matcher: "/api/:path*" }',
    ),
    Snippet(
        "Django (django-cors-headers)",
        'CORS_ALLOWED_ORIGINS = ["https://app.example.com"]\n'
        "CORS_ALLOW_CREDENTIALS = True\n"
        "# never CORS_ALLOW_ALL_ORIGINS = True together with credentials",
    ),
    Snippet(
        "FastAPI",
        "from fastapi.middleware.cors import CORSMiddleware\n"
        "app.add_middleware(\n"
        "    CORSMiddleware,\n"
        '    allow_origins=["https://app.example.com"],\n'
        "    allow_credentials=True,\n"
        ")",
    ),
)

ADMIN_EXAMPLES = (
    Snippet(
        "nginx",
        "location /phpmyadmin/ {\n  allow 203.0.113.10;  # your office or VPN address\n"
        "  deny all;\n}",
    ),
    Snippet(
        "Caddy",
        "example.com {\n  @admin {\n    path /phpmyadmin/* /adminer.php\n"
        "    not remote_ip 203.0.113.10\n  }\n  respond @admin 404\n}",
    ),
    Snippet("Apache", '<Location "/phpmyadmin">\n  Require ip 203.0.113.10\n</Location>'),
    Snippet(
        "Cloudflare",
        "Zero Trust > Access > Applications > Add an application > Self-hosted\n"
        "Domain: example.com, path: phpmyadmin\n"
        "Policy: Allow, include the emails of the people who use it",
    ),
)

LOOK_ONLY: list[Code] = [
    # Security 100: CORS
    Code(
        "SF-SEC-111",
        "Any site can read logged-in answers (CORS)",
        ("cors.reflect_credentials",),
        passed="CORS doesn't echo other sites' origins with credentials",
        sources=CORS,
        preset=Preset(
            why="The app copies any Origin it is sent into Access-Control-Allow-Origin and allows "
            "credentials. A page on any website your visitor opens can call your app with their "
            "cookies and read the answer: their profile, orders or tokens.",
            steps=(
                "Keep a fixed list of the origins that really call this app (usually only your "
                "own front end).",
                "Echo the Origin only when it is on that list, and add Vary: Origin.",
                "Re-check this issue: SecFlash sends a made-up origin and looks at the answer.",
            ),
            examples=CORS_ALLOWLIST,
            false_alarm="Not a leak when the addresses listed send nothing that depends on a "
            "login, but then credentials don't need to be allowed either.",
            refs=(
                MDN_CORS,
                mdn_header("Access-Control-Allow-Credentials"),
                WSTG_CORS,
                PORTSWIGGER_CORS,
            ),
        ),
        owasp=("A02",),
        cwe=(942,),
    ),
    Code(
        "SF-SEC-112",
        "CORS sends * with credentials",
        ("cors.wildcard_credentials",),
        passed="CORS never pairs * with credentials",
        sources=CORS,
        preset=Preset(
            why="Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true is a "
            "pair browsers refuse, so it leaks nothing by itself. It shows the server was set "
            "up to share logged-in answers with anyone; the usual 'fix' when it doesn't work is "
            "echoing the origin, which does leak.",
            steps=(
                "If the API needs cookies, send your own site's origin instead of *.",
                "If it doesn't, drop Access-Control-Allow-Credentials.",
            ),
            examples=CORS_ALLOWLIST,
            false_alarm="Harmless as it stands in every current browser; it's a sign of a CORS "
            "setup worth tidying, not an open door.",
            refs=(mdn_header("Access-Control-Allow-Origin"), MDN_CORS, WSTG_CORS),
        ),
        owasp=("A02",),
        cwe=(942,),
    ),
    Code(
        "SF-SEC-113",
        "CORS trusts the null origin",
        ("cors.null_origin",),
        passed="CORS doesn't trust the null origin",
        sources=CORS,
        preset=Preset(
            why="Access-Control-Allow-Origin: null looks like 'nobody', but any site can send "
            "Origin: null from a sandboxed iframe. With credentials allowed it reads logged-in "
            "answers; without, anything public-but-unlisted.",
            steps=(
                "Remove null (and 'file://') from the allowed origins.",
                "Allow only your own sites' origins, as a fixed list.",
            ),
            examples=CORS_ALLOWLIST,
            false_alarm="Only safe when the answers hold nothing that isn't public anyway and no "
            "credentials are allowed.",
            refs=(WSTG_CORS, PORTSWIGGER_CORS, MDN_CORS),
        ),
        owasp=("A02",),
        cwe=(942,),
    ),
    Code(
        "SF-SEC-114",
        "CORS echoes any origin",
        ("cors.reflect_any",),
        passed="CORS doesn't echo every origin",
        sources=CORS,
        preset=Preset(
            why="The app copies any Origin into Access-Control-Allow-Origin, without allowing "
            "credentials. Any site can read these answers, but only what someone without a login "
            "would see, so it matters only for data you meant to keep to your own front end.",
            steps=(
                "If the data is public, nothing to do (or send * to say so plainly).",
                "Otherwise allow only your own sites' origins.",
            ),
            examples=CORS_ALLOWLIST,
            false_alarm="Public APIs, fonts and open data are meant to be readable by any site.",
            refs=(MDN_CORS, WSTG_CORS),
        ),
        owasp=("A02",),
        cwe=(942,),
    ),
    # Security 300: admin panels
    Code(
        "SF-SEC-310",
        "Admin panel open to the internet",
        ("admin_panel.",),
        passed="No well-known admin panel answers",
        sources=ADMIN,
        preset=Preset(
            why="A database tool, server manager or back-office login on the open internet is "
            "the first thing bots try with leaked and common passwords, and a hole in the panel "
            "itself reaches everything it manages. CMS logins at their standard address are "
            "expected; database tools and server managers shouldn't be public at all.",
            steps=(
                "If nobody uses it, remove it from the server.",
                "Otherwise put it behind a VPN, an IP allow list or your host's access "
                "protection, so the login page isn't reachable from the internet.",
                "Keep strong passwords and two-factor on the accounts that use it.",
            ),
            examples=ADMIN_EXAMPLES,
            false_alarm="A CMS login (WordPress, Joomla, Django, Strapi) at its usual address is "
            "normal for a site run on it; that's why those are only 'good to know'.",
            refs=(
                (
                    "OWASP WSTG: Enumerate admin interfaces",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_"
                    "Application_Security_Testing/02-Configuration_and_Deployment_Management_"
                    "Testing/05-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
                ),
                owasp_cs("Authentication"),
            ),
        ),
        owasp=("A02",),
    ),
    # Email 100: MTA-STS policy and TLS-RPT
    Code(
        "SF-EML-112",
        "MTA-STS policy file is broken",
        ("email.mta_sts_policy_bad",),
        passed="MTA-STS policy file is valid",
        sources=DNS,
        preset=Preset(
            why="The _mta-sts record promises a policy, but senders can't use the file (missing, "
            "wrong type, missing lines, or your mail servers not listed). Senders then skip "
            "MTA-STS, or in enforce mode may refuse to deliver to a server the policy doesn't "
            "list.",
            steps=(
                "Serve the file at https://mta-sts.<your domain>/.well-known/mta-sts.txt over a "
                "valid certificate, as text/plain, with no redirect.",
                "List every MX host (or a *. pattern), plus version, mode and max_age.",
                "Change the id in the _mta-sts record so senders fetch it again.",
            ),
            snippet=Snippet(
                "mta-sts.txt",
                "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800",
            ),
            examples=(
                Snippet(
                    "nginx",
                    "server {\n  server_name mta-sts.example.com;\n"
                    "  location = /.well-known/mta-sts.txt {\n"
                    "    default_type text/plain;\n    root /srv/mta-sts;\n  }\n}",
                ),
                Snippet(
                    "Caddy",
                    "mta-sts.example.com {\n  root * /srv/mta-sts\n"
                    "  header /.well-known/mta-sts.txt Content-Type text/plain\n"
                    "  file_server\n}",
                ),
                Snippet("DNS TXT · _mta-sts", "v=STSv1; id=20261030"),
            ),
            false_alarm="If you just changed mail providers, the evidence may list the new MX "
            "hosts: update the policy rather than the MX records.",
            refs=(rfc(8461, "SMTP MTA Strict Transport Security"),),
        ),
    ),
    Code(
        "SF-EML-113",
        "MTA-STS not enforced",
        ("email.mta_sts_testing",),
        passed="MTA-STS enforced",
        sources=DNS,
        preset=Preset(
            why="In testing (or none) mode senders read the policy but still deliver when TLS "
            "fails or the certificate is wrong, so mail can still be read on the way.",
            steps=(
                "Read the TLS-RPT reports for a couple of weeks and make sure no real sender "
                "fails.",
                "Change mode: testing to mode: enforce in the policy file and update the id in "
                "the _mta-sts record.",
            ),
            snippet=Snippet(
                "mta-sts.txt",
                "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800",
            ),
            false_alarm="Testing mode is the right first step; it becomes a problem only when it "
            "stays that way for months.",
            refs=(rfc(8461, "SMTP MTA Strict Transport Security"), rfc(8460, "SMTP TLS Reporting")),
        ),
    ),
    Code(
        "SF-EML-114",
        "No TLS-RPT record",
        ("email.tlsrpt_missing",),
        passed="TLS-RPT record found",
        sources=DNS,
        preset=Preset(
            why="Mail servers that can't deliver to you over TLS have nowhere to report it, so a "
            "downgrade attack or an expired certificate on your mail server goes unnoticed.",
            steps=(
                "Add a TXT record at _smtp._tls with an address that receives the daily reports.",
                "Use a mailbox or a reporting service you actually read.",
            ),
            snippet=Snippet(
                "DNS TXT · _smtp._tls", "v=TLSRPTv1; rua=mailto:tls-reports@example.com"
            ),
            false_alarm="Reports only: nothing breaks without it. A domain that receives no mail "
            "doesn't need it (SecFlash asks only when the domain has MX records).",
            refs=(rfc(8460, "SMTP TLS Reporting"),),
        ),
    ),
    # Email 200: CAA and DNSSEC
    Code(
        "SF-EML-203",
        "No CAA record",
        ("dns.caa_missing",),
        passed="CAA record limits who issues certificates",
        sources=DNS,
        preset=Preset(
            why="Without a CAA record any certificate authority may issue a certificate for "
            "your domain. With one, the others must refuse, which cuts off one way to get a "
            "valid certificate for your site.",
            steps=(
                "Find which authorities issue your certificates (your host or CDN says; Let's "
                "Encrypt and Google Trust Services are common).",
                "Add one CAA issue line per authority at the domain, and an iodef line for "
                "reports if you like.",
            ),
            snippet=Snippet("DNS CAA · @", '0 issue "letsencrypt.org"'),
            examples=(
                Snippet("Let's Encrypt", 'example.com.  CAA  0 issue "letsencrypt.org"'),
                Snippet(
                    "Let's Encrypt and Google (Vercel, Cloudflare, Firebase)",
                    'example.com.  CAA  0 issue "letsencrypt.org"\n'
                    'example.com.  CAA  0 issue "pki.goog"',
                ),
                Snippet("Reports", 'example.com.  CAA  0 iodef "mailto:security@example.com"'),
            ),
            false_alarm="Good to know, not a hole: everything works without it. List every "
            "authority your hosts use, or their next renewal fails.",
            refs=(
                rfc(8659, "DNS Certification Authority Authorization (CAA)"),
                ("Let's Encrypt: CAA", "https://letsencrypt.org/docs/caa/"),
            ),
        ),
    ),
    Code(
        "SF-EML-204",
        "DNSSEC not turned on",
        ("dns.dnssec_off",),
        passed="DNSSEC turned on",
        sources=DNS,
        preset=Preset(
            why="Without DNSSEC a resolver can't tell a forged DNS answer from a real one, so an "
            "attacker who can poison a resolver's cache can send your visitors and mail "
            "elsewhere.",
            steps=(
                "Turn on DNSSEC at your DNS host (Cloudflare, Route 53, most registrars have a "
                "switch).",
                "Add the DS record it shows you at your registrar, if the two are different "
                "companies.",
            ),
            false_alarm="Many large sites don't sign their domain, and a wrong DS record takes a "
            "domain offline, so use your host's switch rather than doing it by hand.",
            refs=(
                rfc(4033, "DNS Security Introduction and Requirements"),
                ("Cloudflare: DNSSEC", "https://developers.cloudflare.com/dns/dnssec/"),
            ),
        ),
    ),
]
