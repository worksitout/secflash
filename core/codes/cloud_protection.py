"""SF codes for Cloudflare's protection checks (SF-CLD-305 to 311), with our preset text: managed
WAF rules, records that go around the proxy, rate limiting, Bot Fight Mode, DNSSEC, security level
and HSTS. The older Cloudflare codes (301 to 304) are in core.codes.cloud.
Uses: core.codes.model, core.codes.cloud (shared labels). Used by: core.codes.
"""

from core.codes.cloud import CF_ORIGIN_REF, CRYPTO, MISCONFIG
from core.codes.model import Code, Preset

WAF_REF = ("Cloudflare: WAF managed rules", "https://developers.cloudflare.com/waf/managed-rules/")
PROXY_REF = ("Cloudflare: proxy status", "https://developers.cloudflare.com/dns/proxy-status/")
RATE_REF = (
    "Cloudflare: rate limiting rules",
    "https://developers.cloudflare.com/waf/rate-limiting-rules/",
)
BOTS_REF = (
    "Cloudflare: Bot Fight Mode",
    "https://developers.cloudflare.com/bots/get-started/bot-fight-mode/",
)
DNSSEC_REF = ("Cloudflare: DNSSEC", "https://developers.cloudflare.com/dns/dnssec/")
LEVEL_REF = (
    "Cloudflare: security level",
    "https://developers.cloudflare.com/waf/tools/security-level/",
)
HSTS_REF = (
    "Cloudflare: HTTP Strict Transport Security",
    "https://developers.cloudflare.com/ssl/edge-certificates/additional-options/"
    "http-strict-transport-security/",
)

_RECHECK = "Run the check on the Cloud page to confirm."

CLOUDFLARE_PROTECTION: tuple[Code, ...] = (
    Code(
        "SF-CLD-305",
        "No managed WAF rules on a Cloudflare zone",
        ("cloud.cloudflare.waf_off.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="No managed ruleset shows as switched on for this zone. Managed rules are "
            "Cloudflare's own filters for common attacks, such as SQL injection and freshly "
            "published exploits, and they stop that traffic before it reaches your server. "
            "The Free plan has a small ruleset Cloudflare runs by itself. The larger Cloudflare "
            "Managed and OWASP rulesets come with Pro and higher.",
            steps=(
                "In Cloudflare, open Security, WAF, Managed rules.",
                "On Free, check the Free Managed Ruleset is on. That's all the plan offers.",
                "On Pro or higher, turn on the Cloudflare Managed Ruleset.",
                _RECHECK,
            ),
            false_alarm="On the Free plan the free ruleset may be running without showing "
            "here, so the finding is only a note there. Mark it as expected once you've looked.",
            refs=(WAF_REF,),
        ),
    ),
    Code(
        "SF-CLD-306",
        "DNS record goes around Cloudflare",
        ("cloud.cloudflare.dns_only.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="This record points straight at a server instead of going through Cloudflare. "
            "The server's address is public, and Cloudflare's firewall, rate limits and DDoS "
            "protection never see the traffic that goes to it. Other records in the same zone "
            "are proxied, so this one is the way around them.",
            steps=(
                "In Cloudflare's DNS tab, find the record named on the finding.",
                "If it serves web traffic, switch it from DNS only to Proxied.",
                "If it can't be proxied, such as SSH or a game server, limit that port in the "
                "server's firewall to the addresses that need it.",
                _RECHECK,
            ),
            false_alarm="Some records have to stay DNS only: SSH, FTP, or a service on a port "
            "Cloudflare doesn't proxy. Mail hosts are left out already. Mark the rest as "
            "expected.",
            refs=(PROXY_REF, CF_ORIGIN_REF),
        ),
    ),
    Code(
        "SF-CLD-307",
        "No Cloudflare rate limiting rule",
        ("cloud.cloudflare.no_rate_limit.",),
        owasp=MISCONFIG,
        cwe=(770,),
        preset=Preset(
            why="This zone has no rate limiting rule. Nothing at Cloudflare slows down someone "
            "who sends thousands of requests to your login, sign-up or API, which is how "
            "password guessing and scraping work.",
            steps=(
                "In Cloudflare, open Security, WAF, Rate limiting rules.",
                "Add a rule for your login or API path, such as 10 requests in 10 seconds.",
                "Start with the action Managed Challenge, and watch for real users caught by it.",
            ),
            false_alarm="If your app or server already limits requests itself, the result is "
            "much the same: mark it as expected.",
            refs=(RATE_REF,),
        ),
    ),
    Code(
        "SF-CLD-308",
        "Bot Fight Mode is off",
        ("cloud.cloudflare.bot_fight_off.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="Bot Fight Mode is off for this zone. Cloudflare then lets through traffic it "
            "already knows comes from bots, such as scrapers and password guessers, without a "
            "challenge.",
            steps=(
                "In Cloudflare, open Security, Bots.",
                "Turn on Bot Fight Mode. It's free on every plan.",
                "Check that your own scripts and webhooks still get through.",
            ),
            false_alarm="Bot Fight Mode can't be tuned on Free, and it can block your own API "
            "clients or monitoring. If you turned it off for that reason, mark it as expected.",
            refs=(BOTS_REF,),
        ),
    ),
    Code(
        "SF-CLD-309",
        "DNSSEC is off",
        ("cloud.cloudflare.dnssec_off.",),
        owasp=CRYPTO,
        cwe=(345,),
        preset=Preset(
            why="DNS answers for this domain aren't signed. A resolver can't tell a forged "
            "answer from a real one, so an attacker who can tamper with DNS can send your "
            "visitors or your mail to a server of their own.",
            steps=(
                "In Cloudflare, open DNS, Settings and turn on DNSSEC.",
                "Add the DS record Cloudflare shows at your registrar. Cloudflare Registrar "
                "adds it for you.",
                "Wait until Cloudflare shows DNSSEC as active, which can take a day.",
            ),
            false_alarm="A few registrars and top-level domains don't support DNSSEC. If yours "
            "doesn't, mark it as expected.",
            refs=(DNSSEC_REF,),
        ),
    ),
    Code(
        "SF-CLD-310",
        "Cloudflare security level is low",
        ("cloud.cloudflare.security_level.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="This zone's security level is set below Cloudflare's default. At a low level "
            "Cloudflare challenges only the worst-known addresses, or none, so more suspicious "
            "visitors reach your server unchecked.",
            steps=(
                "In Cloudflare, open Security, Settings.",
                "Set Security Level to Medium.",
                "During an attack, switch to I'm Under Attack, and back after.",
            ),
            false_alarm="An API used only by other servers may need a low level so its callers "
            "aren't challenged. Mark it as expected there.",
            refs=(LEVEL_REF,),
        ),
    ),
    Code(
        "SF-CLD-311",
        "Cloudflare doesn't send HSTS",
        ("cloud.cloudflare.hsts_off.",),
        owasp=CRYPTO,
        cwe=(319,),
        preset=Preset(
            why="Cloudflare isn't adding the HSTS header for this zone. Without it a browser "
            "may try plain HTTP first, and on that first request an attacker on the network "
            "can read the visit or send it somewhere else.",
            steps=(
                "Check that every subdomain you use works over HTTPS.",
                "In Cloudflare, open SSL/TLS, Edge Certificates.",
                "Turn on HTTP Strict Transport Security, starting with a short max age.",
            ),
            false_alarm="If your own server already sends the Strict-Transport-Security "
            "header, visitors get it anyway: mark it as expected.",
            refs=(HSTS_REF,),
        ),
    ),
)
