"""Names the hosting platform a host sits on, from what a scan already has: the last name of its
CNAME chain, or the Server header a liveness probe read. Says whether that platform always puts a
firewall in front (the same platforms core.host_block.edge_firewall names). No match is "not
known", never "self-hosted". Standard library only.
Uses: nothing. Used by: worker.jobs.surface_names.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Platform:
    name: str
    # The always-on firewall's name, or "" when the platform's firewall is a separate product.
    firewall: str = ""


VERCEL = Platform("Vercel", "Vercel Firewall")
CLOUDFLARE = Platform("Cloudflare", "Cloudflare")

# The CNAME targets each platform documents for custom domains (a name equal to the suffix or
# ending in "." + suffix matches).
_CNAME_SUFFIXES: list[tuple[str, Platform]] = [
    ("vercel-dns.com", VERCEL),
    ("vercel.app", VERCEL),
    ("pages.dev", Platform("Cloudflare Pages", "Cloudflare")),
    ("workers.dev", Platform("Cloudflare Workers", "Cloudflare")),
    ("cdn.cloudflare.net", CLOUDFLARE),
    ("netlify.app", Platform("Netlify")),
    ("netlify.com", Platform("Netlify")),
    ("github.io", Platform("GitHub Pages")),
    ("herokuapp.com", Platform("Heroku")),
    ("herokudns.com", Platform("Heroku")),
    ("onrender.com", Platform("Render")),
    ("fly.dev", Platform("Fly.io")),
    ("railway.app", Platform("Railway")),
    ("web.app", Platform("Firebase Hosting")),
    ("firebaseapp.com", Platform("Firebase Hosting")),
    ("azurewebsites.net", Platform("Azure App Service")),
    ("cloudfront.net", Platform("Amazon CloudFront")),
    ("fastly.net", Platform("Fastly")),
    ("myshopify.com", Platform("Shopify")),
    ("ghs.googlehosted.com", Platform("Google")),
]

# Server header values, lower-case, as the platforms send them.
_SERVERS: dict[str, Platform] = {
    "vercel": VERCEL,
    "cloudflare": CLOUDFLARE,
    "netlify": Platform("Netlify"),
    "github.com": Platform("GitHub Pages"),
    "cloudfront": Platform("Amazon CloudFront"),
}


def platform_of(cname_end: str = "", server: str = "") -> Platform | None:
    """The platform behind a host. cname_end: the last name of its CNAME chain ("" when it has no
    CNAME). server: a Server header, if a probe read one."""
    name = cname_end.strip().rstrip(".").lower()
    for suffix, platform in _CNAME_SUFFIXES:
        if name == suffix or name.endswith("." + suffix):
            return platform
    return _SERVERS.get(server.strip().lower())
