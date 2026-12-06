"""SF codes for the hosting exposure checks, with our preset text: load balancers that answer
plain HTTP, missing delete protection and unused addresses or disks on Hetzner (SF-CLD-107 to 109)
and DigitalOcean (207 to 213, with open databases, Kubernetes and Spaces), a public R2 bucket on
Cloudflare (312) and, on Supabase, a public bucket and an open or unencrypted database (526 to 528).
Uses: core.codes.model. Used by: core.codes.
"""

from core.codes.model import Code, Preset

MISCONFIG = ("A02",)  # OWASP Top 10:2025 Security Misconfiguration
CRYPTO = ("A04",)  # OWASP Top 10:2025 Cryptographic Failures
ACCESS = ("A01",)  # OWASP Top 10:2025 Broken Access Control
CLEARTEXT = 319  # CWE: cleartext transmission of sensitive information
OPEN_TO_ALL = 1327  # CWE: binding to an unrestricted address
LISTING = 548  # CWE: exposure of information through directory listing

HETZNER_LB_REF = (
    "Hetzner: Load Balancers",
    "https://docs.hetzner.com/networking/load-balancers/overview/",
)
HETZNER_PROTECTION_REF = (
    "Hetzner: Cloud servers FAQ (protection)",
    "https://docs.hetzner.com/cloud/servers/faq/",
)
HETZNER_IP_REF = (
    "Hetzner: Primary IPs",
    "https://docs.hetzner.com/cloud/servers/primary-ips/overview/",
)
DO_DB_REF = (
    "DigitalOcean: secure a database cluster",
    "https://docs.digitalocean.com/products/databases/postgresql/how-to/secure/",
)
DO_LB_REF = (
    "DigitalOcean: load balancer settings",
    "https://docs.digitalocean.com/products/networking/load-balancers/how-to/manage/",
)
DO_UPGRADE_REF = (
    "DigitalOcean: upgrade a Kubernetes cluster",
    "https://docs.digitalocean.com/products/kubernetes/how-to/upgrade-cluster/",
)
DO_CONTROL_PLANE_REF = (
    "DigitalOcean: control plane firewall",
    "https://docs.digitalocean.com/products/kubernetes/how-to/add-control-plane-firewall/",
)
DO_SPACES_REF = (
    "DigitalOcean: Spaces file listing",
    "https://docs.digitalocean.com/products/spaces/how-to/set-file-listing-permissions/",
)
DO_IP_REF = (
    "DigitalOcean: Reserved IPs",
    "https://docs.digitalocean.com/products/networking/reserved-ips/",
)
DO_VOLUME_REF = ("DigitalOcean: Volumes", "https://docs.digitalocean.com/products/volumes/")
R2_REF = (
    "Cloudflare: public R2 buckets",
    "https://developers.cloudflare.com/r2/buckets/public-buckets/",
)
SB_STORAGE_REF = (
    "Supabase: storage buckets",
    "https://supabase.com/docs/guides/storage/buckets/fundamentals",
)
SB_NETWORK_REF = (
    "Supabase: network restrictions",
    "https://supabase.com/docs/guides/platform/network-restrictions",
)
SB_SSL_REF = (
    "Supabase: SSL enforcement",
    "https://supabase.com/docs/guides/platform/ssl-enforcement",
)

_RECHECK = "Run the check on the Cloud page to confirm."


def _plain_http(number: int, where: str, console: str, ref: tuple[str, str]) -> Code:
    """A load balancer answering plain HTTP reads the same on both providers."""
    return Code(
        f"SF-CLD-{number}",
        f"{where} load balancer answers plain HTTP",
        (f"cloud.{where.lower()}.lb_plain_http.",),
        attack=("T1557",),
        owasp=CRYPTO,
        cwe=(CLEARTEXT,),
        preset=Preset(
            why="This load balancer serves visitors over plain HTTP and doesn't send them on to "
            "HTTPS. Anyone on the way, such as on shared Wi-Fi, can read or change what's sent, "
            "including logins and session cookies.",
            steps=(
                f"Open the load balancer in {console}.",
                "Give it an HTTPS service with a certificate, if it has none.",
                "Turn on the redirect from HTTP to HTTPS.",
                _RECHECK,
            ),
            false_alarm="If the servers behind it already answer every HTTP request with a "
            "redirect to HTTPS, visitors are covered: mark it as expected.",
            refs=(ref,),
        ),
    )


def _unused_ip(number: int, where: str, what: str, ref: tuple[str, str]) -> Code:
    """A public address assigned to nothing reads the same on both providers."""
    return Code(
        f"SF-CLD-{number}",
        f"{where} {what} is assigned to nothing",
        (f"cloud.{where.lower()}.unused_ip.",),
        preset=Preset(
            why=f"This {what} isn't assigned to any machine. It's still billed, and DNS records "
            "or firewall rules that still name it point at nothing now, and at someone else's "
            "machine once you release it.",
            steps=(
                "Check your DNS records and firewall rules for this address and remove it.",
                "Assign it to a machine, or release it.",
            ),
            false_alarm="An address kept on purpose, for a machine you're about to rebuild or "
            "to keep an allow-listed address, can be marked as expected.",
            refs=(ref,),
        ),
    )


CLOUD_EXPOSURE: tuple[Code, ...] = (
    _plain_http(107, "Hetzner", "the Hetzner console", HETZNER_LB_REF),
    Code(
        "SF-CLD-108",
        "Hetzner resource has no delete protection",
        ("cloud.hetzner.no_delete_protection.",),
        preset=Preset(
            why="This server, volume or network can be deleted in one step. A wrong click, a "
            "script pointed at the wrong project or a leaked token with write access is "
            "enough, and Hetzner can't bring a deleted resource back.",
            steps=(
                "Open the resource in the Hetzner console.",
                "In its menu, turn on Protection.",
                "To delete it later, turn protection off first.",
            ),
            false_alarm="Machines you create and delete all the time, such as build runners, "
            "don't need it: mark them as expected.",
            refs=(HETZNER_PROTECTION_REF,),
        ),
    ),
    _unused_ip(109, "Hetzner", "primary IP", HETZNER_IP_REF),
    Code(
        "SF-CLD-207",
        "DigitalOcean database has no trusted sources",
        ("cloud.digitalocean.db_no_trusted_sources.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="This managed database has no trusted sources set. DigitalOcean's docs say it "
            "then accepts connections from any address, so the password is all that stands "
            "between it and automated guessing or a leaked connection string.",
            steps=(
                "In DigitalOcean, open the database, then Settings, Trusted sources.",
                "Add the Droplets, apps or Kubernetes clusters that use it.",
                "Add your own address only if you connect from your computer.",
                _RECHECK,
            ),
            false_alarm="SecFlash reads that the list is empty and hasn't tried to connect. If "
            "the database is reachable only on a private network, mark it as expected.",
            refs=(DO_DB_REF,),
        ),
    ),
    _plain_http(208, "DigitalOcean", "DigitalOcean", DO_LB_REF),
    Code(
        "SF-CLD-209",
        "Kubernetes cluster doesn't upgrade by itself",
        ("cloud.digitalocean.k8s_no_auto_upgrade.",),
        owasp=("A03",),
        preset=Preset(
            why="This cluster has automatic upgrades off. Kubernetes security fixes arrive as "
            "patch releases, so the cluster keeps known holes until someone upgrades it by hand, "
            "and old versions drop out of support.",
            steps=(
                "In DigitalOcean, open the cluster's Settings.",
                "Turn on automatic upgrades and pick a quiet maintenance window.",
                _RECHECK,
            ),
            false_alarm="If you upgrade on your own schedule and keep to it, mark it as expected.",
            refs=(DO_UPGRADE_REF,),
        ),
    ),
    Code(
        "SF-CLD-210",
        "Kubernetes control plane is open to everyone",
        ("cloud.digitalocean.k8s_open_control_plane.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="The cluster's API server answers every address on the internet. A leaked "
            "kubeconfig or a hole in the API server can then be used from anywhere, and whoever "
            "controls the API controls every workload.",
            steps=(
                "In DigitalOcean, open the cluster's Settings.",
                "Turn on the control plane firewall.",
                "Allow only the addresses you and your CI deploy from.",
                _RECHECK,
            ),
            false_alarm="A CI service with changing addresses may need it open. Then keep "
            "kubeconfig files short-lived, and mark it as expected.",
            refs=(DO_CONTROL_PLANE_REF,),
        ),
    ),
    Code(
        "SF-CLD-211",
        "Space lists its files to anyone",
        ("cloud.digitalocean.space_lists_files.",),
        attack=("T1530",),
        owasp=ACCESS,
        cwe=(LISTING,),
        preset=Preset(
            why="The Space's address answers with the name of every file in it. A visitor can "
            "then find and download files you never linked to, such as backups, exports or "
            "other people's uploads.",
            steps=(
                "In DigitalOcean, open the Space's Settings.",
                "Set File Listing to Restricted.",
                "Look through what was listed and move anything private out, or rotate it.",
                _RECHECK,
            ),
            false_alarm="A Space that's a public download folder may list on purpose. Only "
            "Spaces behind a CDN endpoint are checked, and single public files aren't.",
            refs=(DO_SPACES_REF,),
        ),
    ),
    _unused_ip(212, "DigitalOcean", "reserved IP", DO_IP_REF),
    Code(
        "SF-CLD-213",
        "DigitalOcean volume is attached to nothing",
        ("cloud.digitalocean.unused_volume.",),
        preset=Preset(
            why="This volume isn't attached to any Droplet. It's still billed, and the data on "
            "it, often an old database or uploads, sits there with nobody looking after it.",
            steps=(
                "Find out what's on it: attach it to a Droplet and look.",
                "If you may need the data, take a snapshot and delete the volume.",
                "If not, delete it.",
            ),
            false_alarm="A volume kept between rebuilds on purpose can be marked as expected.",
            refs=(DO_VOLUME_REF,),
        ),
    ),
    Code(
        "SF-CLD-312",
        "R2 bucket is public",
        ("cloud.cloudflare.r2_public.",),
        attack=("T1530",),
        owasp=ACCESS,
        preset=Preset(
            why="Anyone who knows or guesses a file's name can download it from this bucket. "
            "It's medium when the r2.dev address is on: Cloudflare means that for testing, and "
            "it has no WAF, cache or access rules. A bucket on your own domain is info.",
            steps=(
                "Check what's in the bucket: is all of it meant for everyone?",
                "If not, turn off public access under R2, the bucket's Settings.",
                "For files that must stay public, use a custom domain and turn r2.dev off.",
                "Hand out private files with signed links.",
            ),
            false_alarm="Images, downloads and other files made for everyone belong in a "
            "public bucket: mark it as expected.",
            refs=(R2_REF,),
        ),
    ),
    Code(
        "SF-CLD-526",
        "Supabase storage bucket is public",
        ("cloud.supabase.public_bucket.",),
        attack=("T1530",),
        owasp=ACCESS,
        preset=Preset(
            why="Files in a public bucket can be downloaded by anyone who has their address. "
            "No login is asked and no storage policy is checked for reading, so it's the wrong "
            "place for invoices, exports or private uploads.",
            steps=(
                "In Supabase, open Storage and look at what the bucket holds.",
                "If it isn't meant for everyone, edit the bucket and turn Public off.",
                "Serve private files with signed URLs, and add policies for who may read.",
                _RECHECK,
            ),
            false_alarm="Avatars, site images and other files made for everyone belong in a "
            "public bucket: mark it as expected.",
            refs=(SB_STORAGE_REF,),
        ),
    ),
    Code(
        "SF-CLD-527",
        "Supabase database accepts connections from any address",
        ("cloud.supabase.db_open.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="Postgres and the connection pooler answer the whole internet. A leaked or "
            "guessed database password then works from anywhere, and it goes around row level "
            "security. It's info when Supabase lists no addresses at all, which isn't proven to "
            "mean the same.",
            steps=(
                "In Supabase, open Database, Settings, Network Restrictions.",
                "Allow only the addresses your servers connect from.",
                "Apps that use only the Supabase API or client library need no address here.",
                _RECHECK,
            ),
            false_alarm="This is Supabase's default, and serverless hosts with changing "
            "addresses can't be listed. With a long random database password you can mark it "
            "as expected.",
            refs=(SB_NETWORK_REF,),
        ),
    ),
    Code(
        "SF-CLD-528",
        "Supabase database doesn't enforce SSL",
        ("cloud.supabase.ssl_not_enforced.",),
        attack=("T1557",),
        owasp=CRYPTO,
        cwe=(CLEARTEXT,),
        preset=Preset(
            why="The database accepts connections that aren't encrypted. A client set up "
            "without SSL sends the database password and every row it reads in the clear, "
            "where anyone on the way can copy them.",
            steps=(
                "In Supabase, open Database, Settings.",
                "Turn on Enforce SSL on incoming connections.",
                "Check that your own clients connect with sslmode=require or stricter.",
                _RECHECK,
            ),
            false_alarm="Apps that only use the Supabase API are always encrypted. This is "
            "about direct database connections.",
            refs=(SB_SSL_REF,),
        ),
    ),
)
