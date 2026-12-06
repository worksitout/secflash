"""SF-SEC codes for how the site is served: headers (100, in core.codes.headers), encryption
(200), firewall and hosting (300), with our preset text. Scripts and privacy (400, 500) are in
core.codes.site_pages, code (700) in core.codes.repo_code, ZAP's attack tests (600) in
core.codes.zap.
Uses: core.codes.model, core.codes.headers, core.codes.stack_examples. Used by: core.codes.
"""

from core.codes.headers import HEADERS
from core.codes.model import Code, Preset, Snippet
from core.codes.stack_examples import header_examples, owasp_cs

H = ("headers",)

SECURITY: list[Code] = [
    *HEADERS,
    # 200 Encryption (TLS)
    Code(
        "SF-SEC-201",
        "Page not served over HTTPS",
        ("headers.no_https",),
        attack=("T1557",),
        passed="Pages served over HTTPS",
        sources=H,
        preset=Preset(
            why="Over plain http everything a visitor sends and receives, passwords included, "
            "can be read and changed by anyone on the network between them and you.",
            steps=(
                "Get a free certificate (Let's Encrypt; most hosts and Caddy do it for you).",
                "Serve every page over https and redirect http to https.",
            ),
            examples=(
                Snippet(
                    "Caddy",
                    "# Caddy gets and renews the certificate on its own\nexample.com {\n"
                    "  reverse_proxy localhost:3000\n}",
                ),
                Snippet("nginx (certbot)", "sudo certbot --nginx -d example.com"),
                Snippet("Apache (certbot)", "sudo certbot --apache -d example.com"),
            ),
            refs=(owasp_cs("Transport_Layer_Security"),),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-SEC-202",
        "http doesn't redirect to https",
        ("headers.no_https_redirect",),
        passed="HTTP redirects to HTTPS",
        sources=H,
        preset=Preset(
            why="Visitors who type your address without https:// stay on the unencrypted "
            "version, where their traffic can be read or changed.",
            steps=(
                "Answer every http request with a permanent redirect (301 or 308) to the same "
                "address on https.",
                "Then add HSTS so browsers skip http next time.",
            ),
            snippet=Snippet(
                "nginx",
                "server {\n  listen 80;\n  server_name example.com;\n"
                "  return 301 https://$host$request_uri;\n}",
            ),
            examples=(
                Snippet(
                    "nginx",
                    "server {\n  listen 80;\n  server_name example.com;\n"
                    "  return 301 https://$host$request_uri;\n}",
                ),
                Snippet(
                    "Caddy", "# Caddy redirects http to https by itself for a site with a domain"
                ),
                Snippet(
                    "Apache",
                    "<VirtualHost *:80>\n  ServerName example.com\n"
                    "  Redirect permanent / https://example.com/\n</VirtualHost>",
                ),
                Snippet("Cloudflare", "SSL/TLS > Edge Certificates > Always Use HTTPS: On"),
            ),
            false_alarm="Vercel, Netlify and Cloudflare Pages redirect to https on their own; if "
            "you host there, check the scanned address is the one you serve.",
            refs=(owasp_cs("Transport_Layer_Security"), owasp_cs("HTTP_Strict_Transport_Security")),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    Code(
        "SF-SEC-203",
        "Weak TLS setup",
        ("tls.grade",),
        attack=("T1557",),
        passed="TLS set up well",
        sources=("tls",),
        preset=Preset(
            why="Old protocols (TLS 1.0 and 1.1) and weak ciphers have known breaks. Browsers "
            "warn about them, and a strong attacker on the network can decrypt traffic.",
            steps=(
                "Allow only TLS 1.2 and 1.3 in the web server or load balancer.",
                "Use your server's 'modern' or 'intermediate' cipher preset (Mozilla's SSL "
                "Configuration Generator writes one for your server).",
                "Make sure the full certificate chain is served.",
            ),
            snippet=Snippet("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
            examples=(
                Snippet("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
                Snippet("Apache", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
                Snippet("Caddy", "example.com {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}"),
                Snippet("Cloudflare", "SSL/TLS > Edge Certificates > Minimum TLS Version: TLS 1.2"),
            ),
            refs=(
                ("Mozilla SSL Configuration Generator", "https://ssl-config.mozilla.org/"),
                owasp_cs("Transport_Layer_Security"),
            ),
        ),
        owasp=("A04",),
        cwe=(326,),
    ),
    Code(
        "SF-SEC-204",
        "Certificate not valid",
        ("tls.invalid_cert",),
        passed="Certificate valid",
        sources=("tls",),
        preset=Preset(
            why="Browsers show a full-page warning for an invalid certificate, so most visitors "
            "leave, and the ones who click through can't tell your site from an impostor.",
            steps=(
                "Check the certificate covers this exact host name and hasn't expired.",
                "Serve the full chain (your certificate plus the intermediate).",
                "Let your host or Caddy / certbot renew it automatically.",
            ),
        ),
        owasp=("A04",),
    ),
    Code(
        "SF-SEC-205",
        "Certificate expires soon",
        ("tls.cert_expiring",),
        passed="Certificate not close to expiry",
        sources=("tls",),
        preset=Preset(
            why="When the certificate expires, browsers block the site with a warning page until "
            "a new one is installed.",
            steps=(
                "Renew the certificate now.",
                "Check automatic renewal is set up and working (certbot renew --dry-run, or your "
                "host's certificate settings).",
            ),
        ),
        owasp=("A04",),
    ),
    Code(
        "SF-SEC-206",
        "Mixed content",
        ("mixed_content",),
        passed="No mixed content",
        sources=("page_visit",),
        preset=Preset(
            why="An https page that loads scripts or images over http can be changed on the way: "
            "a script loaded over http can be swapped for an attacker's.",
            steps=(
                "Change the http:// addresses in the page to https:// (or //).",
                "Add upgrade-insecure-requests to your CSP as a safety net.",
            ),
            snippet=Snippet("HTTP header", "Content-Security-Policy: upgrade-insecure-requests"),
            examples=header_examples("Content-Security-Policy", "upgrade-insecure-requests"),
            refs=(
                (
                    "MDN: Mixed content",
                    "https://developer.mozilla.org/en-US/docs/Web/Security/Defenses/Mixed_content",
                ),
            ),
        ),
        owasp=("A04",),
        cwe=(319,),
    ),
    # 207, 208: SecFlash's own TLS look with tlsx, from the box (worker.jobs.tls_local).
    Code(
        "SF-SEC-207",
        "Old TLS versions switched on",
        ("tls.old_versions",),
        attack=("T1557",),
        passed="Only TLS 1.2 and 1.3 offered",
        sources=("tls",),
        preset=Preset(
            why="SSL 3, TLS 1.0 and TLS 1.1 have known breaks, and every current browser has "
            "dropped them. Leaving them on helps no real visitor and lets an attacker on the "
            "network push old clients onto a weaker connection.",
            steps=(
                "Allow only TLS 1.2 and 1.3 in the web server, load balancer or CDN.",
                "Re-check this issue after the change.",
            ),
            snippet=Snippet("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
            examples=(
                Snippet("nginx", "ssl_protocols TLSv1.2 TLSv1.3;"),
                Snippet("Apache", "SSLProtocol -all +TLSv1.2 +TLSv1.3"),
                Snippet("Caddy", "example.com {\n  tls {\n    protocols tls1.2 tls1.3\n  }\n}"),
                Snippet("Cloudflare", "SSL/TLS > Edge Certificates > Minimum TLS Version: TLS 1.2"),
            ),
            refs=(
                ("Mozilla SSL Configuration Generator", "https://ssl-config.mozilla.org/"),
                owasp_cs("Transport_Layer_Security"),
            ),
        ),
        owasp=("A04",),
        cwe=(327,),
    ),
    Code(
        "SF-SEC-208",
        "Weak ciphers allowed",
        ("tls.weak_ciphers",),
        attack=("T1557",),
        passed="No weak ciphers offered",
        sources=("tls",),
        preset=Preset(
            why="A cipher is the method that scrambles the traffic. Old ones (RC4, 3DES, plain "
            "RSA key exchange, CBC modes) have known weaknesses, so a patient attacker who "
            "records the traffic may read it later.",
            steps=(
                "Use your server's 'intermediate' cipher list from Mozilla's SSL Configuration "
                "Generator.",
                "Turn off TLS 1.0 and 1.1 too: most weak ciphers only exist there.",
            ),
            refs=(
                ("Mozilla SSL Configuration Generator", "https://ssl-config.mozilla.org/"),
                ("ciphersuite.info: cipher suite ratings", "https://ciphersuite.info/"),
            ),
        ),
        owasp=("A04",),
        cwe=(327,),
    ),
    Code("SF-SEC-299", "Other encryption finding", ("tls.",), catch_all=True, owasp=("A04",)),
    # 300 Firewall and hosting
    Code(
        "SF-SEC-301",
        "No web firewall in front",
        ("waf.none", "waf.present"),
        passed="Web firewall in front",
        sources=("waf_present",),
        preset=Preset(
            why="A web firewall (WAF) blocks common attacks and floods before they reach your "
            "app. Without one, every request hits your server directly.",
            steps=(
                "Put the site behind a platform with a firewall (Cloudflare's free plan, or your "
                "host's own firewall), or turn on the Coraza web firewall in SecFlash's Servers "
                "page if the site runs on your own box.",
                "Re-check this issue afterwards: SecFlash looks for the firewall's signs.",
            ),
        ),
    ),
    Code(
        "SF-SEC-302",
        "Risky ports open",
        ("surface.ports.",),
        attack=("T1133",),
        passed="No risky ports open",
        sources=("attack_surface",),
        preset=Preset(
            why="Databases, admin panels and remote logins reachable from the internet are the "
            "first thing automated attackers try, usually with leaked or default passwords.",
            steps=(
                "Close every port the public doesn't need in the server or cloud firewall; "
                "web sites usually need only 80 and 443.",
                "Reach databases and admin tools over a VPN or SSH tunnel instead.",
            ),
        ),
        owasp=("A02",),
    ),
    Code(
        "SF-SEC-303",
        "Known vulnerabilities on the host",
        ("surface.cve.",),
        attack=("T1190",),
        passed="No known vulnerabilities on open ports",
        sources=("attack_surface",),
        preset=Preset(
            why="The software answering on these ports has published security holes, which "
            "attackers scan the whole internet for.",
            steps=(
                "Update the software named in the evidence to a fixed version.",
                "If the service doesn't need to be public, close the port instead.",
            ),
        ),
        owasp=("A03",),
        cwe=(1395,),
    ),
    Code(
        "SF-SEC-304",
        "Subdomains found",
        ("surface.subdomains",),
        sources=("attack_surface",),
        preset=Preset(
            why="Every live subdomain is part of what an attacker can reach. Forgotten ones are "
            "often old, unpatched and less protected than the main site.",
            steps=(
                "Go through the list and confirm each subdomain is yours and still needed.",
                "Remove the DNS records of anything you no longer use.",
            ),
        ),
    ),
    Code(
        "SF-SEC-305",
        "Test or staging host is public",
        ("surface.nonprod",),
        passed="No public test or staging hosts",
        sources=("attack_surface",),
        preset=Preset(
            why="Staging and test copies often run with debug mode on, test accounts and weaker "
            "settings, but reach the same data or code as production.",
            steps=(
                "Put staging behind a login (your host's deployment protection, basic auth or "
                "a VPN).",
                "Or take it off the public internet when it isn't in use.",
            ),
        ),
        owasp=("A02",),
    ),
    Code(
        "SF-SEC-306",
        "Test or staging host named in records",
        ("surface.nonprod_seen",),
        preset=Preset(
            why="A certificate was issued for a test or staging name, so the host exists or "
            "existed. SecFlash couldn't reach it, but a forgotten copy with debug mode on is an "
            "easy way in if it is public.",
            steps=(
                "Open the address. If it answers from the internet, protect it as for "
                "SF-SEC-305 (a login in front, or take it offline).",
                "If you no longer use it, delete its DNS record.",
            ),
            false_alarm="Certificate logs keep every name forever; if the host no longer "
            "resolves or answers, there is nothing to do.",
            refs=(owasp_cs("Attack_Surface_Analysis"),),
        ),
    ),
    Code("SF-SEC-307", "Nuclei template matched", ("nuclei.",), catch_all=True),
    # The pass comes from the run itself (worker.jobs.takeover): only a finished Nuclei run can say
    # so, and attack_surface also finishes without Nuclei.
    Code(
        "SF-SEC-308",
        "Subdomain can be taken over",
        ("surface.takeover",),
        attack=("T1584.001",),
        sources=("attack_surface",),
        preset=Preset(
            why="This subdomain points at an outside service that answers as if nobody has "
            "claimed it. Anyone who signs up there can serve their own pages on your subdomain, "
            "with your name and your cookies.",
            steps=(
                "Open the evidence to see which service the subdomain points at.",
                "If you no longer use it, delete the DNS record.",
                "If you still need it, claim the name again in that service's dashboard.",
            ),
            false_alarm='The match is on the service\'s own "not found" page. A service that '
            "is only down for a moment can look the same, so open the address before you delete "
            "anything.",
            refs=(owasp_cs("Subdomain_Takeover_Prevention"),),
        ),
        owasp=("A02",),
    ),
    Code(
        "SF-SEC-309",
        "Subdomain points at a name that doesn't exist",
        ("surface.dangling_cname",),
        attack=("T1584.001",),
        passed="No subdomain points at a name that doesn't exist",
        sources=("attack_surface",),
        preset=Preset(
            why="The record still sends visitors to a name that is gone, usually a service you "
            "removed. If someone else can register or claim that name, they can serve their own "
            "pages on your subdomain.",
            steps=(
                "Delete the record if you no longer use the subdomain.",
                "Or point it at a service you still run.",
            ),
            snippet=Snippet(
                "DNS CNAME · old",
                "; delete the record that points at the removed service\n"
                "old.example.com.  CNAME  old-app.removed-host.example.\n"
                "; or point it at one you still run\n"
                "old.example.com.  CNAME  app.your-host.example.",
            ),
            refs=(owasp_cs("Subdomain_Takeover_Prevention"),),
        ),
        owasp=("A02",),
    ),
    Code(
        "SF-SEC-311",
        "Name shows the server behind the CDN",
        ("surface.origin_exposed.",),
        passed="No name shows the server behind the CDN",
        sources=("attack_surface",),
        preset=Preset(
            why="Your app sits behind a CDN or firewall service, but another name of your "
            "domain points straight at the server. Anyone who looks it up can send traffic "
            "to the server directly and skip the protection in front.",
            steps=(
                "Send that name through the CDN too, or give it another address.",
                "Let the server's firewall accept web traffic only from the CDN's addresses.",
                "If the address was public before, consider moving the server to a new one.",
            ),
            false_alarm="A name for a service that can't go through the CDN, such as mail or "
            "SSH, still shows the address. Mark it as expected if the server only accepts that "
            "service there.",
        ),
        owasp=("A02",),
    ),
    Code("SF-SEC-399", "Other hosting finding", ("surface.", "waf."), catch_all=True),
]
