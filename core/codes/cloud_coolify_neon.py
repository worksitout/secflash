"""SF codes for the Coolify and Neon account checks, with our preset text. Like the other newer
hosting checks they sit below 100, ten per provider: Coolify 061 to 066, Neon 071 to 075.
Uses: core.codes.model. Used by: core.codes.
"""

from core.codes.model import Code, Preset

MISCONFIG = ("A02",)  # OWASP Top 10:2025 Security Misconfiguration
CRYPTO = ("A04",)  # OWASP Top 10:2025 Cryptographic Failures
SUPPLY = ("A03",)  # OWASP Top 10:2025 Software Supply Chain Failures
AUTH = ("A07",)  # OWASP Top 10:2025 Authentication Failures
CLEARTEXT = 319  # CWE: cleartext transmission of sensitive information
OPEN_TO_ALL = 1327  # CWE: binding to an unrestricted address
LEAKED_FILE = 538  # CWE: sensitive information in an externally accessible file
OUTDATED = 1104  # CWE: use of unmaintained third-party components
ONE_FACTOR = 308  # CWE: use of single-factor authentication

_RECHECK = "Run the check on the Cloud page to confirm."

COOLIFY_DB_REF = ("Coolify: databases", "https://coolify.io/docs/databases/")
COOLIFY_BACKUP_REF = ("Coolify: database backups", "https://coolify.io/docs/databases/backups")
COOLIFY_DOMAINS_REF = ("Coolify: domains", "https://coolify.io/docs/knowledge-base/domains")
COOLIFY_ENV_REF = (
    "Coolify: environment variables (build secrets)",
    "https://coolify.io/docs/applications/configuration/environment-variables",
)
COOLIFY_UPGRADE_REF = ("Coolify: upgrade", "https://coolify.io/docs/get-started/upgrade")
NEON_IP_REF = ("Neon: IP Allow", "https://neon.com/docs/introduction/ip-allow")
NEON_PROTECT_REF = ("Neon: protected branches", "https://neon.com/docs/guides/protected-branches")
NEON_HISTORY_REF = (
    "Neon: history window",
    "https://neon.com/docs/postgres/backup-restore/history-window",
)
NEON_LOGICAL_REF = (
    "Neon: logical replication",
    "https://neon.com/docs/guides/logical-replication-neon",
)
NEON_2FA_REF = ("Neon: two-factor authentication", "https://neon.com/docs/manage/accounts")

COOLIFY: tuple[Code, ...] = (
    Code(
        "SF-CLD-061",
        "Coolify database is reachable from the internet",
        ("cloud.coolify.public_database.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="The database is published on a public port of the server. Anyone on the "
            "internet can try to connect, and the password is all that stands between it and "
            "automated guessing or a leaked connection string.",
            steps=(
                "In Coolify, open the database, then General.",
                "Turn off Make it publicly available and restart the database.",
                "Point your apps at the internal address Coolify shows; apps on the same server "
                "reach it without a public port.",
                _RECHECK,
            ),
            false_alarm="You need it to connect from your own computer or from a host outside "
            "the server. If that's on purpose, keep the server's firewall to your own address "
            "and mark it as expected.",
            refs=(COOLIFY_DB_REF,),
        ),
    ),
    Code(
        "SF-CLD-062",
        "Coolify app is served over plain HTTP only",
        ("cloud.coolify.no_https.",),
        owasp=CRYPTO,
        cwe=(CLEARTEXT,),
        preset=Preset(
            why="Every domain of this app is written with http://, so Coolify's proxy asks for "
            "no certificate and serves it unencrypted. Anyone on the network can read the page "
            "and change it on the way.",
            steps=(
                "In Coolify, open the app, then General, Domains.",
                "Write each domain with https:// and save. Coolify gets a Let's Encrypt "
                "certificate on the next deploy.",
                "Redeploy, then open the https:// address.",
            ),
            false_alarm="Behind Cloudflare Tunnel or another proxy that ends HTTPS for you, "
            "http:// is the usual setting: mark it as expected.",
            refs=(COOLIFY_DOMAINS_REF,),
        ),
    ),
    Code(
        "SF-CLD-063",
        "Coolify app doesn't force HTTPS",
        ("cloud.coolify.no_force_https.",),
        owasp=CRYPTO,
        cwe=(CLEARTEXT,),
        preset=Preset(
            why="The app has an https:// domain, but visitors who arrive over plain HTTP stay "
            "on it. On HTTP anyone on the network can read the page and change it on the way.",
            steps=(
                "In Coolify, open the app, then Advanced.",
                "Turn on Force HTTPS and redeploy.",
                "Open the http:// address to check it now redirects.",
            ),
            false_alarm="If the app itself redirects every HTTP request to HTTPS, the result is "
            "the same: mark it as expected.",
            refs=(COOLIFY_DOMAINS_REF,),
        ),
    ),
    Code(
        "SF-CLD-064",
        "Coolify app passes its variables to the build as build arguments",
        ("cloud.coolify.build_args.",),
        owasp=MISCONFIG,
        cwe=(LEAKED_FILE,),
        preset=Preset(
            why="Build secrets are off for this app, so every variable available during the "
            "build goes in as a Docker build argument. Build arguments can stay in the image's "
            "metadata, where anyone with the image can read them.",
            steps=(
                "In Coolify, open the app's settings and set Build secrets to Docker BuildKit "
                "secrets (the build server needs BuildKit).",
                "Or open Environment Variables and make each secret available at runtime only.",
                "Redeploy, then rotate any key that was in an image you pushed or shared.",
            ),
            false_alarm="If none of the app's variables are secrets, or the image never leaves "
            "the server, mark it as expected.",
            refs=(COOLIFY_ENV_REF,),
        ),
    ),
    Code(
        "SF-CLD-065",
        "Coolify is behind its newest release",
        ("cloud.coolify.outdated",),
        owasp=SUPPLY,
        cwe=(OUTDATED,),
        preset=Preset(
            why="This instance runs an older Coolify than the newest release on Coolify's own "
            "version list. Coolify fixes security holes in new releases, and Coolify runs with "
            "full control of every server it manages.",
            steps=(
                "In Coolify, open Settings, Updates.",
                "Upgrade now, or turn on auto-update.",
                _RECHECK,
            ),
            false_alarm="If you hold the version on purpose while you test an upgrade, mark it "
            "as expected for a while.",
            refs=(COOLIFY_UPGRADE_REF,),
        ),
    ),
    Code(
        "SF-CLD-066",
        "Coolify database has no scheduled backup",
        ("cloud.coolify.no_backup.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="No backup schedule is on for this database. A broken disk, a bad migration or "
            "someone deleting data can't be undone.",
            steps=(
                "In Coolify, open the database, then Backups.",
                "Add a scheduled backup, for example daily.",
                "Add S3 storage under Storages and tick it on the backup, so a copy lives off "
                "the server.",
            ),
            false_alarm="If you back it up another way (a dump job, the server's own "
            "snapshots), mark it as expected.",
            refs=(COOLIFY_BACKUP_REF,),
        ),
    ),
)

NEON: tuple[Code, ...] = (
    Code(
        "SF-CLD-071",
        "Neon project accepts connections from any address",
        ("cloud.neon.open_to_all.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="Your Neon plan has IP Allow, but this project has no allowed addresses, so "
            "every address on the internet can try to connect. The password is all that stands "
            "between the database and a leaked connection string.",
            steps=(
                "In Neon, open the project, then Settings, Networking.",
                "Under IP Allow, add the addresses of your app servers and your own address.",
                "Save, then check that your app still connects.",
                _RECHECK,
            ),
            false_alarm="Serverless hosts (Vercel, Netlify functions) connect from changing "
            "addresses and can't be listed. If that's how your app connects, mark it as "
            "expected.",
            refs=(NEON_IP_REF,),
        ),
    ),
    Code(
        "SF-CLD-072",
        "Neon default branch isn't protected",
        ("cloud.neon.branch_unprotected.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="The project's default branch, usually production, isn't protected. It can be "
            "deleted or reset from its parent by mistake, and branches made from it reuse its "
            "passwords.",
            steps=(
                "In Neon, open the project, then Branches.",
                "Open the default branch and click Protect.",
            ),
            false_alarm="A project that only holds test data doesn't need it: mark it as expected.",
            refs=(NEON_PROTECT_REF,),
        ),
    ),
    Code(
        "SF-CLD-073",
        "Neon project keeps no restore history",
        ("cloud.neon.no_history.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="The project's history window is zero, which turns off instant restore. A "
            "dropped table or a bad update can't be undone by going back to a moment before it.",
            steps=(
                "In Neon, open the project, then Settings, Postgres.",
                "Under History window, move the slider to at least a few hours (Free allows up "
                "to 6 hours, Launch 7 days, Scale 30 days).",
            ),
            false_alarm="A project that only holds data you can rebuild doesn't need it: mark "
            "it as expected.",
            refs=(NEON_HISTORY_REF,),
        ),
    ),
    Code(
        "SF-CLD-074",
        "Neon logical replication is on",
        ("cloud.neon.logical_replication.",),
        owasp=MISCONFIG,
        preset=Preset(
            why="Logical replication is on for this project. A role allowed to replicate can "
            "stream every change in the database to somewhere else, and Neon can't turn it off "
            "again for the project.",
            steps=(
                "Check which services subscribe to the project (a data warehouse, a sync tool).",
                "Keep the replication role's password with those services only, and remove "
                "subscriptions you no longer use.",
            ),
            false_alarm="If you switched it on for a sync or a warehouse, mark it as expected.",
            refs=(NEON_LOGICAL_REF,),
        ),
    ),
    Code(
        "SF-CLD-075",
        "Neon organization doesn't require two-factor",
        ("cloud.neon.org_mfa.",),
        owasp=AUTH,
        cwe=(ONE_FACTOR,),
        preset=Preset(
            why="The organization doesn't require two-factor, so a member can sign in with a "
            "password alone. A phished or reused password then reaches every database in it.",
            steps=(
                "In Neon, switch to the organization and open its Settings.",
                "Turn on the setting that requires two-factor authentication for members.",
                "Each member then sets up 2FA or a passkey under Account settings.",
            ),
            false_alarm="If every member signs in through a provider that already asks for a "
            "second factor, mark it as expected.",
            refs=(NEON_2FA_REF,),
        ),
    ),
)
