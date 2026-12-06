"""SF codes for hosting accounts (SF-CLD): what the Hetzner, DigitalOcean, Cloudflare and Vercel
checks find, with our preset text, and the one code every provider shares: an address in the
account that isn't an app in SecFlash (SF-CLD-701). The rest are in the cloud_* tables beside
this one. Check ids carry a server, firewall or zone name after a stable prefix, so these codes
match on the prefix. Hosting findings aren't report findings: the group is outside GROUPS.
Uses: core.codes.model. Used by: core.codes and its cloud_* tables, core.codes.export.
"""

from core.codes.model import Code, Group, Preset, Subgroup

CLOUD_GROUP = Group(
    "cloud",
    "CLD",
    "Cloud and hosting",
    (
        Subgroup(100, "Hetzner Cloud"),
        Subgroup(200, "DigitalOcean"),
        Subgroup(300, "Cloudflare"),
        Subgroup(400, "Vercel"),
        Subgroup(500, "Supabase"),
        Subgroup(600, "GitHub"),
        Subgroup(700, "Find your apps"),
        Subgroup(800, "Setup files"),
        Subgroup(900, "Containers"),
    ),
)

HETZNER_REF = ("Hetzner: Cloud Firewalls", "https://docs.hetzner.com/cloud/firewalls/overview/")
DO_REF = (
    "DigitalOcean: Cloud Firewalls",
    "https://docs.digitalocean.com/products/networking/firewalls/",
)
DOCKER_UFW_REF = (
    "Docker: packet filtering and firewalls",
    "https://docs.docker.com/engine/network/packet-filtering-firewalls/",
)
CF_MODES_REF = (
    "Cloudflare: encryption modes",
    "https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/",
)
CF_ORIGIN_CA_REF = (
    "Cloudflare: Origin CA certificates",
    "https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/",
)
CF_HTTPS_REF = (
    "Cloudflare: Always Use HTTPS",
    "https://developers.cloudflare.com/ssl/edge-certificates/additional-options/always-use-https/",
)
CF_TLS_REF = (
    "Cloudflare: Minimum TLS Version",
    "https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/",
)
CF_ORIGIN_REF = (
    "Cloudflare: protect your origin server",
    "https://developers.cloudflare.com/fundamentals/security/protect-your-origin-server/",
)
VERCEL_PROTECT_REF = (
    "Vercel: Deployment Protection",
    "https://vercel.com/docs/deployment-protection",
)
VERCEL_GIT_REF = (
    "Vercel: Git settings",
    "https://vercel.com/docs/project-configuration/git-settings",
)
VERCEL_LISTING_REF = ("Vercel: Directory Listing", "https://vercel.com/docs/directory-listing")

MISCONFIG = ("A02",)  # OWASP Top 10:2025 Security Misconfiguration
CRYPTO = ("A04",)  # OWASP Top 10:2025 Cryptographic Failures
OPEN_TO_ALL = 1327  # CWE: binding to an unrestricted address

_NO_PUBLIC = "A server with no public address has nothing to protect this way."


def _unused(number: int, where: str, what: str, ref: tuple[str, str]) -> Code:
    """A firewall applied to nothing reads the same on both providers."""
    return Code(
        f"SF-CLD-{number}",
        f"{where} firewall applied to nothing",
        (f"cloud.{where.lower()}.unused_firewall.",),
        preset=Preset(
            why=f"This firewall isn't applied to any {what}, so it protects nothing. It often "
            f"means a {what} was replaced and the new one was left without these rules.",
            steps=(
                f"Check whether a {what} should be using it.",
                f"Apply it to that {what}, or delete it if it's left over.",
            ),
            false_alarm=f"A firewall kept ready for a {what} you haven't made yet is fine: mark "
            "it as expected.",
            refs=(ref,),
        ),
    )


def _open_port(number: int, where: str, console: str, ref: tuple[str, str]) -> Code:
    """A rule that opens a risky port to everyone reads the same on both providers."""
    return Code(
        f"SF-CLD-{number}",
        f"{where} firewall opens a risky port to everyone",
        (f"cloud.{where.lower()}.open_port.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="A firewall rule lets the whole internet reach a service that should stay "
            "private. Databases, Docker's API and admin panels are what automated scanners look "
            "for first, for password guessing and known holes.",
            steps=(
                f"Open the firewall named on the finding in the {console}.",
                "Change the rule's source from 0.0.0.0/0 and ::/0 to your own addresses.",
                "If another server needs the port, use a private network and its address.",
                "To reach the service yourself, use SSH or WireGuard.",
            ),
            false_alarm="The rule only says the door is open: if nothing listens on that port, "
            "nothing answers. An app that has to be public on a port like 8080 can be marked as "
            "expected.",
            refs=(ref,),
        ),
    )


HOSTING: tuple[Code, ...] = (
    Code(
        "SF-CLD-101",
        "Hetzner server has no firewall",
        ("cloud.hetzner.no_firewall.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="This server has no Hetzner firewall, so every port it listens on can be reached "
            "from the internet. Docker's published ports go around ufw too, so a firewall on the "
            "box itself doesn't cover them. A cloud firewall stops the traffic before it arrives.",
            steps=(
                "In the Hetzner console, open Firewalls and create one.",
                "Allow only what you need: usually 80 and 443, and SSH from your own address.",
                "Apply it to this server.",
                "Run the check on the Cloud page to confirm.",
            ),
            false_alarm=_NO_PUBLIC,
            refs=(HETZNER_REF, DOCKER_UFW_REF),
        ),
    ),
    _open_port(102, "Hetzner", "Hetzner console", HETZNER_REF),
    _unused(103, "Hetzner", "server", HETZNER_REF),
    Code(
        "SF-CLD-201",
        "Droplet has no firewall",
        ("cloud.digitalocean.no_firewall.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="This Droplet has no Cloud Firewall, so every port it listens on can be reached "
            "from the internet. Docker's published ports go around ufw too, so a firewall on the "
            "box itself doesn't cover them. A Cloud Firewall stops the traffic before it arrives.",
            steps=(
                "In DigitalOcean, open Networking, Firewalls and create one.",
                "Allow only what you need: usually 80 and 443, and SSH from your own address.",
                "Apply it to this Droplet, by name or by tag.",
                "Run the check on the Cloud page to confirm.",
            ),
            false_alarm="A firewall applied by tag counts, so this shows only when neither the "
            "Droplet nor its tags are covered. " + _NO_PUBLIC,
            refs=(DO_REF, DOCKER_UFW_REF),
        ),
    ),
    Code(
        "SF-CLD-202",
        "Firewall lets anyone reach every port",
        ("cloud.digitalocean.all_ports.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="A rule opens every TCP port to the whole internet, so this firewall blocks "
            "nothing. Anything the Droplet listens on is public, including what you started for "
            "a moment and forgot.",
            steps=(
                "Open the firewall in DigitalOcean's Networking, Firewalls.",
                "Delete the rule for all ports.",
                "Add one rule for each port you need, with SSH limited to your own address.",
            ),
            false_alarm="On a throwaway test Droplet it does no harm, but it's easy to forget: "
            "mark it as expected only there.",
            refs=(DO_REF,),
        ),
    ),
    _open_port(203, "DigitalOcean", "DigitalOcean console", DO_REF),
    _unused(204, "DigitalOcean", "Droplet", DO_REF),
    Code(
        "SF-CLD-301",
        "Cloudflare SSL mode doesn't encrypt to your server",
        ("cloud.cloudflare.ssl_mode.",),
        attack=("T1557",),
        owasp=CRYPTO,
        cwe=(319,),
        preset=Preset(
            why="Traffic between Cloudflare and your server isn't fully encrypted, yet visitors "
            "still see a padlock. In Flexible mode Cloudflare talks to your server over plain "
            "HTTP, and in Off nothing is encrypted at all, so anyone on that path can read or "
            "change it.",
            steps=(
                "Put a certificate on your server: a free Origin Certificate or Let's Encrypt.",
                "Make sure the server answers on port 443.",
                "In Cloudflare, open SSL/TLS and set the mode to Full (strict).",
                "Load the site to check it still works.",
            ),
            false_alarm="A zone with no proxied records sends nothing through Cloudflare, so the "
            "mode has no effect there.",
            refs=(CF_MODES_REF, CF_ORIGIN_CA_REF),
        ),
    ),
    Code(
        "SF-CLD-302",
        "Cloudflare doesn't force HTTPS",
        ("cloud.cloudflare.always_https.",),
        owasp=CRYPTO,
        cwe=(319,),
        preset=Preset(
            why="Visitors who arrive over plain HTTP stay on it unless your app redirects them. "
            "On HTTP anyone on the network can read the page and change it on the way.",
            steps=(
                "In Cloudflare, open SSL/TLS, Edge Certificates.",
                "Turn on Always Use HTTPS.",
                "Open the http:// address to check it now redirects.",
            ),
            false_alarm="If your server or app already redirects every HTTP request to HTTPS, "
            "the result is the same: mark it as expected.",
            refs=(CF_HTTPS_REF,),
        ),
    ),
    Code(
        "SF-CLD-303",
        "Cloudflare still allows old TLS",
        ("cloud.cloudflare.min_tls.",),
        attack=("T1689",),
        owasp=CRYPTO,
        cwe=(326,),
        preset=Preset(
            why="This zone still accepts TLS 1.0 or 1.1, which are retired and have known "
            "weaknesses. Modern browsers stopped using them years ago, so the old versions mostly "
            "serve attackers who force a weaker connection.",
            steps=(
                "In Cloudflare, open SSL/TLS, Edge Certificates.",
                "Set Minimum TLS Version to TLS 1.2.",
                "Check that any old API client or device you rely on still connects.",
            ),
            false_alarm="If you must serve very old devices, keep it and mark it as expected. "
            "Most sites don't have any.",
            refs=(CF_TLS_REF,),
        ),
    ),
    Code(
        "SF-CLD-304",
        "DNS record shows the address behind Cloudflare",
        ("cloud.cloudflare.origin_exposed.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="This record isn't proxied but points at the same address as a proxied one, "
            "which shows anyone your server behind Cloudflare. Attackers can then go straight to "
            "it, around Cloudflare's firewall, rate limits and DDoS protection.",
            steps=(
                "If it's web traffic, turn on the proxy for this record in Cloudflare's DNS tab.",
                "If it can't be proxied, such as mail or SSH, move it to another address.",
                "Limit your server's firewall to Cloudflare's addresses on ports 80 and 443.",
                "If the address has been public for long, think about changing it: old DNS "
                "answers stay in public history.",
            ),
            false_alarm="A record that has to stay unproxied, such as mail on the same box, is a "
            "known trade-off: mark it as expected.",
            refs=(CF_ORIGIN_REF,),
        ),
    ),
    Code(
        "SF-CLD-401",
        "Vercel previews are public",
        ("cloud.vercel.previews_public.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="Anyone with a preview link can open unreleased work on this project. Previews "
            "often run with test data or weaker settings, and their links get passed around.",
            steps=(
                "Open the project's Settings, Deployment Protection.",
                "Turn on Vercel Authentication for preview deployments.",
                "If automated tests need previews, use Protection Bypass for Automation.",
            ),
            false_alarm="A project that's fully public, such as docs or a landing page, has "
            "little to hide in its previews.",
            refs=(VERCEL_PROTECT_REF,),
        ),
    ),
    Code(
        "SF-CLD-402",
        "Pull requests from forks deploy without approval",
        ("cloud.vercel.fork_protection.",),
        attack=("T1677",),
        owasp=("A03",),
        preset=Preset(
            why="Pull requests from forks build without approval, so someone outside your team "
            "can run their code with your project's settings. A build like that can read "
            "environment variables and send them anywhere.",
            steps=(
                "Open the project's Settings, Git.",
                "Turn on Git Fork Protection.",
                "If a stranger's fork has built already, rotate the secrets it could read.",
            ),
            false_alarm="A project with nothing secret in its environment variables risks "
            "little, but outside code still runs on your account.",
            refs=(VERCEL_GIT_REF,),
        ),
    ),
    Code(
        "SF-CLD-403",
        "Vercel directory listing is on",
        ("cloud.vercel.directory_listing.",),
        owasp=("A01",),
        cwe=(548,),
        preset=Preset(
            why="Visitors can browse the files in any folder with no index page. That shows "
            "files you never linked to, such as old builds, exports or notes.",
            steps=(
                "Open the project's Settings, Advanced.",
                "Turn off Directory Listing.",
                "Open a folder address to check it now answers 404.",
            ),
            false_alarm="A project that's meant to be a public file share can keep it on.",
            refs=(VERCEL_LISTING_REF,),
        ),
    ),
)

SURFACE_REF = (
    "OWASP: Attack Surface Analysis Cheat Sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html",
)

FOUND: tuple[Code, ...] = (
    Code(
        "SF-CLD-701",
        "Address in a hosting account isn't an app in SecFlash",
        ("cloud.found.not_in_secflash.",),
        preset=Preset(
            why="A hosting account holds a site or project that SecFlash has no app for. "
            "Nothing here checks it, so an expired certificate, a missing header or a leaked "
            "key on it would go unnoticed. Forgotten projects are the ones that stay unpatched.",
            steps=(
                "On the Cloud page, open Find your apps.",
                "Tick the address and add it. It becomes a normal app and nothing is scanned "
                "until you start a scan.",
                "If the project is no longer needed, delete it at the provider instead.",
            ),
            false_alarm="An address that needs no checking, such as a redirect-only domain or "
            "a project's API address, can be marked as expected.",
            refs=(SURFACE_REF,),
        ),
    ),
)
