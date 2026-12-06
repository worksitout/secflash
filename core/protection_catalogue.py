"""The Protections page's list: outside tools and services worth adding around an app, a server,
a repo and a domain, each with what it is, the steps, its links and where SecFlash reads its state.
A tool SecFlash can verify on the server names its core.protections item (`registry`): the steps
and Verify come from there, never from a second copy. Links and commands were checked against each
provider's own pages on 2026-11-17; nobody pays to be listed.
Uses: core.protections. Used by: app.services.protection_page, tests.
"""

from dataclasses import dataclass
from typing import Literal

from core.protections import BY_ID, Step

Cost = Literal["free", "tier", "paid"]
# Where a state is read: the server's Verify, or what scans and settings already know.
Source = Literal[
    "", "server", "waf", "dmarc", "dnssec", "dependabot", "push_protection", "heartbeat"
]

# (id, name, what it protects: site, server, repo, domain, or "" for all of them)
CATEGORIES: tuple[tuple[str, str, str], ...] = (
    ("site", "Your site from outside", "site"),
    ("login", "Logging in to the server", "server"),
    ("server", "The server itself", "server"),
    ("containers", "Containers", "server"),
    ("data", "Your data", "server"),
    ("code", "Your code and repo", "repo"),
    ("email", "Email and domain", "domain"),
    ("told", "Being told", ""),
)


@dataclass(frozen=True)
class Link:
    label: str
    url: str


@dataclass(frozen=True)
class Tool:
    id: str
    category: str
    name: str
    by: str  # one short line: what it is
    sentence: str  # one sentence: what it does
    what: str  # the pop-up's explanation
    link: Link  # the tool's own site or docs
    cost: Cost = "free"
    registry: str = ""  # a core.protections id: its steps and Verify are used
    source: Source = ""  # where the state comes from, when not from the registry
    steps: tuple[Step, ...] = ()  # a step with no command is just its label
    memory: str = ""  # only where it matters on a small server (about 100 MB and up)
    account: Link | None = None  # the provider's sign-up page, when the tool needs an account
    after: str = ""  # what SecFlash does once it is on; empty when nothing
    alternative: str = ""  # one other tool that does the same job
    logo: str = ""  # a name in the web app's logo table (lib/logos)
    icon: str = "firewall"  # the kind whose Lucide icon shows when there is no logo (lib/kinds)

    @property
    def state_source(self) -> str:
        return "server" if self.registry else self.source

    @property
    def all_steps(self) -> tuple[Step, ...]:
        return BY_ID[self.registry].steps if self.registry else self.steps


def _say(label: str) -> Step:
    return Step(label, "")


GITHUB_SETTINGS = _say("In the repo on GitHub, open Settings, then Advanced Security.")
GITHUB_AFTER = (
    "SecFlash reads this setting in every repo linked to your GitHub connection, and Cloud "
    "lists a repo where it is off."
)
SSH_CLOSED_AFTER = "SecFlash checks that SSH no longer answers from the internet."
GITLEAKS_HOOK = (
    "repos:\n  - repo: https://github.com/gitleaks/gitleaks\n    rev: v8.24.2\n"
    "    hooks:\n      - id: gitleaks"
)

CATALOGUE: tuple[Tool, ...] = (
    # Your site from outside
    Tool(
        id="cloudflare",
        category="site",
        name="Cloudflare",
        by="Shield in front of the site",
        sentence="Filters bad traffic and floods before they reach your server.",
        what="Visitors reach Cloudflare first. It blocks common attacks, absorbs floods and "
        "passes the rest on to your site.",
        cost="tier",
        source="waf",
        steps=(
            _say("Create an account and add your domain."),
            _say("At your registrar, change the name servers to the two Cloudflare gives you."),
            _say(
                "Check the site's DNS record is set to Proxied, then switch on Bot Fight Mode "
                "under Security, Settings."
            ),
        ),
        account=Link("Create account", "https://dash.cloudflare.com/sign-up"),
        link=Link("Cloudflare plans", "https://www.cloudflare.com/plans/"),
        after="Every report looks for a shield in front of each site, and Issues tells you "
        "when one is missing.",
        logo="cloudflare",
    ),
    Tool(
        id="arcjet",
        category="site",
        name="Arcjet",
        by="Protection inside your app",
        sentence="Rate limits, bot blocking and sign-up protection, added in your app's code.",
        what="A library you add to your app. It limits how often one visitor can call a route "
        "and turns away bots and fake sign-ups.",
        cost="tier",
        steps=(
            _say("Create an account and a key in the Arcjet console."),
            _say(
                "Add Arcjet's library to your app and protect the routes you choose. The docs "
                "have a guide for each framework."
            ),
        ),
        account=Link("Create account", "https://console.arcjet.com/"),
        link=Link("Arcjet docs", "https://docs.arcjet.com/"),
        alternative="turnstile",
    ),
    Tool(
        id="turnstile",
        category="site",
        name="Turnstile",
        by="Bot check on forms, by Cloudflare",
        sentence="A quiet human check for login, sign-up and contact forms.",
        what="Takes the place of a CAPTCHA puzzle with a check most people never notice. It "
        "stops scripts from filling in your forms.",
        cost="tier",
        steps=(
            _say(
                "Create a Turnstile widget in the Cloudflare dashboard. You get a site key and "
                "a secret key."
            ),
            _say("Add the widget to the form with the site key."),
            _say("On your server, check the answer of each form with the secret key."),
        ),
        account=Link("Create account", "https://dash.cloudflare.com/sign-up"),
        link=Link("Turnstile docs", "https://developers.cloudflare.com/turnstile/get-started/"),
        logo="cloudflare",
    ),
    Tool(
        id="coraza",
        category="site",
        name="Coraza",
        by="Web firewall on your own server",
        sentence="Blocks requests that look like attacks, using the OWASP rule set.",
        what="For a site with no shield in front. It runs inside the Caddy web server. Give it "
        "time to tune: out of the box it can block real visitors.",
        steps=(
            Step(
                "Build Caddy with the Coraza plugin (this needs xcaddy)",
                "xcaddy build --with github.com/corazawaf/coraza-caddy/v2",
            ),
            _say(
                "Add coraza_waf with the OWASP Core Rule Set to your Caddyfile, as the "
                "plugin's README shows."
            ),
            _say("Read what it blocks for a week and loosen the rules that hit real visitors."),
        ),
        link=Link("Coraza for Caddy", "https://github.com/corazawaf/coraza-caddy"),
    ),
    # Logging in to the server
    Tool(
        id="sshkeys",
        category="login",
        name="SSH keys only",
        by="A setting on the server",
        sentence="Nobody gets in by guessing a password, because passwords are switched off.",
        what="A key is far too long to guess. Add your own key first, then switch passwords off.",
        registry="ssh_keys_only",
        link=Link("OpenSSH manual", "https://man.openbsd.org/sshd_config"),
        after="SecFlash checks it is on: it asks the server from the internet which login "
        "methods it offers.",
        icon="login",
    ),
    Tool(
        id="fail2ban",
        category="login",
        name="fail2ban",
        by="Bans addresses that keep failing to log in",
        sentence="After a few failed logins, that address is blocked for a while.",
        what="Every public server is guessed at all day. fail2ban reads the login log and "
        "blocks the guessers.",
        registry="fail2ban",
        link=Link("fail2ban", "https://github.com/fail2ban/fail2ban"),
        after="SecFlash checks it is installed and running.",
        alternative="crowdsec",
    ),
    Tool(
        id="crowdsec",
        category="login",
        name="CrowdSec",
        by="Bans addresses known to attack others",
        sentence="Like fail2ban, plus a shared list of addresses that attacked other servers.",
        what="Blocks known attackers before they try you. Two parts run: one decides, the "
        "other blocks.",
        registry="crowdsec",
        memory="150 MB",
        link=Link("CrowdSec docs", "https://docs.crowdsec.net/"),
        after="SecFlash checks both parts are running.",
        alternative="fail2ban",
    ),
    Tool(
        id="tailscale",
        category="login",
        name="Tailscale",
        by="Private network for your own devices",
        sentence="SSH answers only to your own devices, not to the internet.",
        what="With SSH off the public internet, there is nothing for an attacker to knock on. "
        "The free plan is for personal use.",
        cost="tier",
        registry="ssh_tailscale",
        account=Link("Create account", "https://login.tailscale.com/start"),
        link=Link("Tailscale docs", "https://tailscale.com/docs"),
        after=SSH_CLOSED_AFTER,
        alternative="wireguard",
        logo="tailscale",
    ),
    Tool(
        id="wireguard",
        category="login",
        name="WireGuard",
        by="Private network you run yourself",
        sentence="The same idea as Tailscale, with no account and more setup.",
        what="A small VPN built into Linux. You make the keys and the config on the server and "
        "on your own computer.",
        registry="ssh_wireguard",
        link=Link("WireGuard quick start", "https://www.wireguard.com/quickstart/"),
        after=SSH_CLOSED_AFTER,
        alternative="tailscale",
        logo="wireguard",
    ),
    # The server itself
    Tool(
        id="patches",
        category="server",
        name="Automatic security updates",
        by="unattended-upgrades",
        sentence="Installs security fixes for the system every day.",
        what="Out-of-date software is the most common way a small server gets broken into.",
        registry="auto_patches",
        link=Link("Debian wiki", "https://wiki.debian.org/UnattendedUpgrades"),
        after="SecFlash alerts if it is turned off, stops running, or leaves updates or a "
        "restart waiting.",
        icon="hosting",
    ),
    Tool(
        id="ufw",
        category="server",
        name="ufw",
        by="Firewall that blocks what is not needed",
        sentence="Only the ports you chose answer. A forgotten service stays out of reach.",
        what="Blocks everything coming in except what you allow. Ports that Docker publishes "
        "go around ufw, so check those in your Compose file.",
        registry="ufw",
        link=Link("ufw manual", "https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html"),
        after="SecFlash checks it is switched on, and the server audit flags risky ports that "
        "answer from the internet.",
    ),
    Tool(
        id="aide",
        category="server",
        name="AIDE",
        by="Notices files that changed",
        sentence="Compares system files with a known-good list and tells you which changed.",
        what="A break-in almost always changes files. AIDE records how they look today and "
        "shows what is different later.",
        registry="aide",
        link=Link("AIDE", "https://aide.github.io/"),
        after="SecFlash checks it is installed and has its list of files.",
        icon="hosting",
    ),
    Tool(
        id="lynis",
        category="server",
        name="Lynis",
        by="Hardening audit with a score",
        sentence="Several hundred checks of the system's settings, with a list of what to tighten.",
        what="You run it when you want and read its suggestions at the end.",
        steps=(
            Step(
                "Install it and run an audit",
                "sudo apt install -y lynis && sudo lynis audit system",
            ),
        ),
        link=Link("Lynis", "https://cisofy.com/lynis/"),
        after="On the server SecFlash runs on, the server audit runs Lynis for you and lists "
        "what it found.",
        icon="hosting",
    ),
    Tool(
        id="falco",
        category="server",
        name="Falco",
        by="Watches what programs do",
        sentence="Flags a shell opened inside a container, a password file being read, and "
        "the like.",
        what="The deepest look and the heaviest. Best on a server with memory to spare.",
        memory="a few hundred MB",
        steps=(_say("Follow Falco's install guide for your system."),),
        link=Link("Falco getting started", "https://falco.org/docs/getting-started/"),
        logo="falco",
    ),
    # Containers
    Tool(
        id="diun",
        category="containers",
        name="Diun",
        by="Notices about newer images",
        sentence="Tells you when an image you run has a newer release.",
        what="Containers stay on the version you started them with, and old images carry "
        "known holes.",
        registry="diun",
        link=Link("Diun", "https://crazymax.dev/diun/"),
        after="Each newer image becomes a SecFlash alert.",
        icon="package",
    ),
    Tool(
        id="dockerbench",
        category="containers",
        name="Docker Bench",
        by="Checks how Docker itself is set up",
        sentence="Docker's own script that checks the daemon and the running containers "
        "against good practice.",
        what="It goes with what SecFlash reads in your Dockerfiles and Compose files: this "
        "one looks at the running Docker.",
        steps=(
            Step(
                "Download it and run it",
                "git clone https://github.com/docker/docker-bench-security.git\n"
                "cd docker-bench-security\nsudo sh docker-bench-security.sh",
            ),
        ),
        link=Link("Docker Bench", "https://github.com/docker/docker-bench-security"),
        logo="docker",
    ),
    # Your data
    Tool(
        id="restic",
        category="data",
        name="restic",
        by="Nightly encrypted backups",
        sentence="A copy of SecFlash's database, encrypted and kept on another machine.",
        what="If the server is lost, everything on it goes too: apps, issues, settings and "
        "saved keys. restic is free. The place it sends to has its own price: see Backblaze B2 "
        "and Hetzner Storage Box.",
        registry="backups",
        link=Link("restic", "https://restic.net/"),
        after="SecFlash alerts if the last good backup gets too old. The Server page has a "
        "restore test.",
        icon="database",
    ),
    Tool(
        id="b2",
        category="data",
        name="Backblaze B2",
        by="A place to send backups",
        sentence="Storage on another company's machines. The first 10 GB are free.",
        what="SecFlash's backups are small, so the free amount is usually enough.",
        cost="tier",
        steps=(
            _say("Create an account and a private bucket."),
            _say(
                "Create an application key for the bucket. restic's docs show how to point a "
                "repository at Backblaze B2: set it as RESTIC_REPOSITORY in "
                "infra/backup/backup.env."
            ),
        ),
        account=Link("Create account", "https://www.backblaze.com/sign-up/cloud-storage"),
        link=Link("B2 pricing", "https://www.backblaze.com/cloud-storage/pricing"),
        after="Once restic sends there, the backup alert covers it.",
        alternative="storagebox",
        logo="backblaze",
    ),
    Tool(
        id="storagebox",
        category="data",
        name="Hetzner Storage Box",
        by="A place to send backups",
        sentence="Storage at Hetzner for a few euros a month. Simple when your server is "
        "already there.",
        what="The one paid entry on this page, listed because it is the least setup for a "
        "Hetzner server.",
        cost="paid",
        steps=(
            _say("Order a Storage Box at Hetzner."),
            _say("Turn on SSH access for it and put its address in infra/backup/backup.env."),
        ),
        account=Link("Order a Storage Box", "https://www.hetzner.com/storage/storage-box/"),
        link=Link("Storage Box docs", "https://docs.hetzner.com/storage/storage-box/"),
        after="Once restic sends there, the backup alert covers it.",
        alternative="b2",
        logo="hetzner",
    ),
    # Your code and repo
    Tool(
        id="dependabot",
        category="code",
        name="Dependabot",
        by="GitHub",
        sentence="Opens a pull request when a package you use has a security fix.",
        what="SecFlash tells you a package has a hole. Dependabot hands you the fix.",
        source="dependabot",
        steps=(
            GITHUB_SETTINGS,
            _say("Enable Dependabot alerts and Dependabot security updates."),
        ),
        link=Link(
            "Dependabot quickstart",
            "https://docs.github.com/en/code-security/getting-started/dependabot-quickstart-guide",
        ),
        after=GITHUB_AFTER,
        alternative="renovate",
        logo="dependabot",
    ),
    Tool(
        id="renovate",
        category="code",
        name="Renovate",
        by="Mend",
        sentence="Like Dependabot, with more control, and it also works on GitLab and Bitbucket.",
        what="A good pick when your code lives outside GitHub, or you want updates grouped.",
        steps=(
            _say("Install the Renovate app and pick the repos it may read."),
            _say("Merge the Configure Renovate pull request it opens, which adds its settings."),
        ),
        account=Link("Install Renovate", "https://github.com/apps/renovate"),
        link=Link("Renovate docs", "https://docs.renovatebot.com/"),
        alternative="dependabot",
        logo="renovate",
    ),
    Tool(
        id="pushprotect",
        category="code",
        name="Push protection",
        by="GitHub secret scanning",
        sentence="GitHub refuses a push that contains a key, before it lands in the repo.",
        what="Included for public repos. Private repos need GitHub Secret Protection, a paid "
        "add-on.",
        cost="tier",
        source="push_protection",
        steps=(
            GITHUB_SETTINGS,
            _say("Enable Secret Protection, then enable Push protection."),
        ),
        link=Link(
            "Push protection on GitHub",
            "https://docs.github.com/en/code-security/secret-scanning/"
            "enabling-secret-scanning-features/enabling-push-protection-for-your-repository",
        ),
        after=GITHUB_AFTER,
        alternative="gitleaks",
        logo="github",
    ),
    Tool(
        id="gitleaks",
        category="code",
        name="Gitleaks hook",
        by="Stops a key before you commit it",
        sentence="A check on your own computer that refuses a commit with a key in it.",
        what="Free everywhere, private repos included. Each developer sets it up once per repo.",
        steps=(
            Step(
                "With the pre-commit tool installed, add this to .pre-commit-config.yaml in "
                "the repo",
                GITLEAKS_HOOK,
            ),
            Step(
                "Move to the newest release and switch the hook on",
                "pre-commit autoupdate && pre-commit install",
            ),
        ),
        link=Link("Gitleaks", "https://github.com/gitleaks/gitleaks"),
        alternative="pushprotect",
        icon="repo",
    ),
    # Email and domain
    Tool(
        id="dmarc",
        category="email",
        name="DMARC reports",
        by="Postmark",
        sentence="A weekly summary of who sends email in your domain's name.",
        what="A DMARC record tells mail servers what to do with fakes. The reports show "
        "whether your own mail passes before you make the rule strict.",
        source="dmarc",
        steps=(
            _say("Enter your email address and your domain."),
            _say("Add the DMARC record it gives you to your DNS."),
        ),
        link=Link("Postmark DMARC", "https://dmarc.postmarkapp.com/"),
        after="Every report reads your DMARC record from public DNS, and Issues tells you "
        "when it is missing or has no report address.",
        icon="email",
    ),
    Tool(
        id="dnssec",
        category="email",
        name="DNSSEC",
        by="A setting at your registrar",
        sentence="Signs your domain's records, so nobody can answer for it with fakes.",
        what="One switch at most registrars and DNS providers.",
        source="dnssec",
        steps=(
            _say("Open the domain at your DNS provider and turn on DNSSEC."),
            _say("If your registrar is a different company, copy the DS record across to it."),
        ),
        link=Link(
            "How DNSSEC works",
            "https://www.cloudflare.com/learning/dns/dnssec/how-dnssec-works/",
        ),
        after="Every report reads it from public DNS.",
        icon="domain",
    ),
    # Being told
    Tool(
        id="healthchecks",
        category="told",
        name="Healthchecks.io",
        by="An alert when the whole server goes silent",
        sentence="An outside service that expects a signal every few minutes and alerts when "
        "it stops.",
        what="It sits outside your server, so it still speaks up when the server, or SecFlash "
        "on it, is down. The free plan is enough.",
        cost="tier",
        source="heartbeat",
        steps=(
            _say("Create an account and one check."),
            _say("Paste the check's address in Integrations, Server, Healthchecks.io."),
        ),
        account=Link("Create account", "https://healthchecks.io/"),
        link=Link("Healthchecks.io docs", "https://healthchecks.io/docs/"),
        after="SecFlash sends the signal every few minutes.",
        icon="channel",
    ),
    Tool(
        id="uptimerobot",
        category="told",
        name="UptimeRobot",
        by="Uptime checks from another network",
        sentence="Checks your sites from outside your own server, every 5 minutes on the free "
        "plan.",
        what="A second pair of eyes on another network, so a problem with your server's own "
        "connection still gets noticed.",
        cost="tier",
        steps=(_say("Create an account and add your site's address."),),
        account=Link("Create account", "https://dashboard.uptimerobot.com/sign-up/"),
        link=Link("UptimeRobot", "https://uptimerobot.com/"),
        icon="channel",
    ),
)

TOOLS = {t.id: t for t in CATALOGUE}
