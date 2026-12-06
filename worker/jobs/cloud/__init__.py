"""The account integrations: each provider's name, the setting that holds its token, and its check.
Adding one here adds it to the daily check, the Cloud page and MCP. All but GitHub are hosting
accounts; GitHub's check reads the settings of the repos linked to apps.

Uses: worker.jobs.cloud (hetzner, cloudflare, supabase, vercel, digitalocean, github, netlify,
render, fly, railway, firebase, coolify, neon, stripe, tailscale).
Used by: worker.jobs.cloud.run, app.routes.cloud, app.mcptools.servers.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from core.findings import FindingIn
from worker.jobs.cloud import (
    cloudflare,
    coolify,
    digitalocean,
    firebase,
    fly,
    github,
    hetzner,
    neon,
    netlify,
    railway,
    render,
    stripe,
    supabase,
    tailscale,
    vercel,
)

Check = Callable[..., tuple[list[FindingIn], dict[str, Any]]]


@dataclass(frozen=True)
class Provider:
    name: str
    secret: str
    check: Check
    hosting: bool = True


PROVIDERS: dict[str, Provider] = {
    "hetzner": Provider("Hetzner Cloud", "hetzner_token", hetzner.check),
    "cloudflare": Provider("Cloudflare", "cloudflare_token", cloudflare.check),
    "supabase": Provider("Supabase", "supabase_token", supabase.check),
    "vercel": Provider("Vercel", "vercel_token", vercel.check),
    "digitalocean": Provider("DigitalOcean", "digitalocean_token", digitalocean.check),
    "github": Provider("GitHub", "github_token", github.check, hosting=False),
    "netlify": Provider("Netlify", "netlify_token", netlify.check),
    "render": Provider("Render", "render_token", render.check),
    "fly": Provider("Fly.io", "fly_token", fly.check),
    "railway": Provider("Railway", "railway_token", railway.check),
    "firebase": Provider("Firebase", "firebase_key", firebase.check),
    "coolify": Provider("Coolify", "coolify_token", coolify.check),
    "neon": Provider("Neon", "neon_token", neon.check),
    "stripe": Provider("Stripe", "stripe_key", stripe.check),
    "tailscale": Provider("Tailscale", "tailscale_token", tailscale.check),
}
