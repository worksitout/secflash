"""The protection registry: every protection and harden step the Server page lists, with what it
does, how to turn it on (exact commands you copy and run yourself) and how Verify checks it.

SecFlash never changes a host: there is no installer service (a writable sidecar wasn't approved),
so "install" is a command you run and Verify is a read-only check that runs as a worker job.
- inside: checked through host-audit (read-only file reads), so only on the box SecFlash runs on;
- outside: checked from the internet through the SSRF guard, so on any server.
Protections in SecFlash's own stack (CrowdSec, Diun, backups) only exist on the local box.
ufw and AIDE (added 2026-11-17 for the Protections page) are read from two files each.
Tailscale, Headscale and Nebula are alternatives to WireGuard: one tunnel is enough, so the ones a
box doesn't use read not_used instead of off. SecFlash ships and installs none of them.
Statuses: on, off, unknown (couldn't tell), not_applicable (this server can't be checked for it),
unavailable (SecFlash can't offer it yet, with the reason), not_used (another tunnel does this job,
or nothing needs it).
Uses: dataclasses. Used by: app.services.protections, core.protection_catalogue,
worker.jobs.server.verify, tests.
"""

from dataclasses import dataclass, field
from typing import Literal

Kind = Literal["protection", "harden"]
STATUSES = ("on", "off", "unknown", "not_applicable", "unavailable", "not_used")


@dataclass(frozen=True)
class Step:
    label: str
    cmd: str


@dataclass(frozen=True)
class Protection:
    id: str
    kind: Kind
    name: str
    what: str
    inside: bool = False  # Verify reads the host through host-audit (local box only)
    outside: bool = False  # Verify checks from the internet (any server)
    local_only: bool = False  # part of SecFlash's own stack: not on other servers
    ram: str = ""
    steps: tuple[Step, ...] = field(default_factory=tuple)
    # How to test it by hand; the Server page records when someone says they did.
    test_steps: tuple[Step, ...] = field(default_factory=tuple)
    docs: str = "/docs/protections#server-page"
    unavailable: str = ""  # non-empty: not offered yet, and why
    alternative_to: str = ""  # the item this replaces: one of them is enough


def profile_on(profile: str) -> str:
    """Adds a compose profile to COMPOSE_PROFILES in .env (kept across update.sh) and starts it."""
    return (
        "cd /opt/secflash && (grep -q '^COMPOSE_PROFILES=' .env || echo 'COMPOSE_PROFILES=' "
        "| sudo tee -a .env >/dev/null) && sudo sed -i -E "
        f"'/^COMPOSE_PROFILES=/{{/[=,]{profile}(,|$)/!{{s/=$/={profile}/;t;s/$/,{profile}/}}}}' "
        f".env && sudo docker compose up -d {profile}"
    )


CROWDSEC_STEPS = (
    Step(
        "Start CrowdSec (it reads the SSH log and decides who is attacking)",
        profile_on("crowdsec"),
    ),
    Step(
        "Install the firewall bouncer on the host (it does the blocking)",
        "curl -s https://install.crowdsec.net | sudo sh "
        "&& sudo apt install -y crowdsec-firewall-bouncer-nftables",
    ),
    Step(
        "Give the bouncer a key and point it at CrowdSec",
        "cd /opt/secflash "
        "&& KEY=$(sudo docker compose exec -T crowdsec cscli bouncers add host-firewall -o raw) "
        '&& sudo sed -i -e "s|^api_key:.*|api_key: $KEY|" '
        "-e 's|^api_url:.*|api_url: http://127.0.0.1:8180/|' "
        "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml "
        "&& sudo systemctl restart crowdsec-firewall-bouncer",
    ),
)

FAIL2BAN_STEPS = (
    Step(
        "Install fail2ban and start it at boot",
        "sudo apt install -y fail2ban && sudo systemctl enable --now fail2ban",
    ),
    Step(
        "Turn the SSH jail on, then check it",
        "printf '[sshd]\\nenabled = true\\n' | sudo tee /etc/fail2ban/jail.d/sshd.local "
        ">/dev/null && sudo systemctl restart fail2ban && sudo fail2ban-client status sshd",
    ),
)

BACKUP_STEPS = (
    Step(
        "Set up restic and the Storage Box once (full steps in infra/backup/README.md)",
        "sudo apt-get install -y restic && cd /opt/secflash "
        "&& cp infra/backup/backup.env.example infra/backup/backup.env",
    ),
    Step("Run one backup by hand", "cd /opt/secflash && sudo ./infra/backup/backup.sh"),
    Step(
        "Turn on the nightly timer",
        "sudo cp /opt/secflash/infra/backup/secflash-backup.{service,timer} /etc/systemd/system/ "
        "&& sudo systemctl daemon-reload && sudo systemctl enable --now secflash-backup.timer",
    ),
)

# Installs from before Diun's notices came into SecFlash have no token for them in .env yet.
DIUN_FIRST = (
    "cd /opt/secflash && (grep -q '^DIUN_WEBHOOK_TOKEN=' .env || echo \"DIUN_WEBHOOK_TOKEN="
    "$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)\" "
    "| sudo tee -a .env >/dev/null) && sudo docker compose up -d api"
)

DIUN_STEPS = (
    Step("Give Diun its token for SecFlash (skips itself when there is one)", DIUN_FIRST),
    Step("Start Diun", profile_on("diun")),
)

# A folder in a command the owner runs, never a path SecFlash writes.
RESTORE_DIR = "/var/tmp/secflash-restore-test"  # noqa: S108
# Run as root, like the nightly backup: its SSH key and restic password are root's. set -a hands
# every setting in backup.env on to restic, as backup.sh does: the repository, the password file
# and a Backblaze B2 or S3 repository's keys.
RESTORE_TEST_STEPS = (
    Step(
        "Restore the latest backup into a scratch folder (your live data isn't touched)",
        "sudo bash -c 'cd /opt/secflash && set -a && . infra/backup/backup.env && set +a "
        f"&& rm -rf {RESTORE_DIR} && mkdir -m 700 {RESTORE_DIR} "
        f"&& restic restore latest --host secflash --tag nightly --target {RESTORE_DIR}'",
    ),
    Step(
        "Check the database dump is readable: this prints how many tables it holds, and "
        "anything above 0 is a pass",
        f"sudo bash -c 'cd /opt/secflash && D=$(find {RESTORE_DIR} -name secflash.dump | head -1) "
        '&& test -s "$D" && docker compose exec -T postgres pg_restore --list < "$D" '
        '| grep -c "TABLE DATA"\'',
    ),
    Step("Delete the scratch folder", f"sudo rm -rf {RESTORE_DIR}"),
)

SSH_CRYPTO_LINES = (
    "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
    "curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512",
    "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,"
    "aes256-ctr,aes192-ctr,aes128-ctr",
    "MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com",
    "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
)
SSH_CRYPTO = (
    "sudo tee /etc/ssh/sshd_config.d/10-secflash-crypto.conf >/dev/null <<'EOF'\n"
    + "\n".join(SSH_CRYPTO_LINES)
    + "\nEOF\nsudo sshd -t && sudo systemctl reload ssh"
)


# The rule the ufw guide opens SSH with: close_ssh and the guide's last step delete exactly it.
SSH_RULE = "22/tcp"


def close_ssh(interface: str) -> str:
    """Lets SSH in on the tunnel only. Run last: until the tunnel works it's your way in. It
    deletes the public rule the ufw guide adds (SSH_RULE)."""
    return (
        f"sudo ufw allow in on {interface} to any port 22 proto tcp "
        f"&& sudo ufw delete allow {SSH_RULE}"
    )


# Steps checked on 2026-11-07 against each project's own docs (and, for paths and flags the docs
# leave out or lag on, its release assets, unit files and source).
TAILSCALE_INSTALL = "curl -fsSL https://tailscale.com/install.sh | sh"  # tailscale.com/kb/1031

TAILSCALE_STEPS = (
    Step(
        "Install Tailscale with its own script, then join your account (open the link it prints)",
        f"{TAILSCALE_INSTALL} && sudo tailscale up",
    ),
    Step(
        "After SSH over Tailscale works, close SSH to the internet (allow it on tailscale0 only)",
        close_ssh("tailscale0"),
    ),
)

HEADSCALE_DEB = (
    "https://github.com/juanfont/headscale/releases/download/"
    "v${HEADSCALE_VERSION}/headscale_${HEADSCALE_VERSION}_linux_${HEADSCALE_ARCH}.deb"
)

HEADSCALE_STEPS = (
    Step(
        "On the box that will run Headscale: install the package (set the newest version from "
        "the releases page; Ubuntu 22.04+ or Debian 12+)",
        'HEADSCALE_VERSION="0.29.7"; HEADSCALE_ARCH="amd64"; '
        f'wget --output-document=headscale.deb "{HEADSCALE_DEB}" '
        "&& sudo apt install ./headscale.deb",
    ),
    Step(
        "Set server_url to the address your devices will use, then restart it",
        "sudo nano /etc/headscale/config.yaml && sudo systemctl restart headscale "
        "&& sudo systemctl status headscale --no-pager",
    ),
    Step(
        "Create a user and note its ID",
        "sudo headscale users create <USER> && sudo headscale users list",
    ),
    Step(
        "Create a sign-up key (it works once, for one hour)",
        "sudo headscale preauthkeys create --user <USER_ID>",
    ),
    Step(
        "On the box you're protecting: install the Tailscale client and join your Headscale",
        f"{TAILSCALE_INSTALL} && sudo tailscale up --login-server <YOUR_HEADSCALE_URL> "
        "--authkey <YOUR_AUTH_KEY>",
    ),
    Step(
        "After SSH over the tunnel works, close SSH to the internet (allow it on tailscale0 only)",
        close_ssh("tailscale0"),
    ),
)

NEBULA_TAR = "nebula-linux-amd64.tar.gz"  # nebula-linux-arm64.tar.gz on ARM
NEBULA_DOWNLOAD = (
    f"curl -fsSLO https://github.com/slackhq/nebula/releases/latest/download/{NEBULA_TAR} "
    f"&& tar xzf {NEBULA_TAR}"
)
NEBULA_RAW = "https://raw.githubusercontent.com/slackhq/nebula/master/examples"

NEBULA_STEPS = (
    Step(
        "On your own computer, not this server: create your certificate authority and sign "
        "certificates. Keep ca.key safe and off your servers. Sign one for your lighthouse the "
        "same way (a host with a fixed public address, UDP 4242 open, am_lighthouse: true). "
        "This is the Linux amd64 download; other systems are on the releases page",
        f'{NEBULA_DOWNLOAD} && ./nebula-cert ca -name "My network"\n'
        './nebula-cert sign -name "server" -networks "<SERVER_NEBULA_IP>/24" -groups "servers"\n'
        './nebula-cert sign -name "laptop" -networks "<LAPTOP_NEBULA_IP>/24" '
        '-groups "laptop,ssh"',
    ),
    Step(
        "On this server: install Nebula and edit its config. Set your lighthouse under "
        "static_host_map and lighthouse.hosts, and add an inbound firewall rule for SSH (port: "
        "22, proto: tcp, group: ssh): the example config has none, so closing the port without "
        "it locks you out. Put ca.crt, server.crt (as host.crt) and server.key (as host.key) in "
        "/etc/nebula",
        f"{NEBULA_DOWNLOAD} && sudo mkdir -p /etc/nebula "
        "&& sudo install -m 755 nebula /usr/local/bin/nebula "
        f"&& sudo curl -fsSL -o /etc/nebula/config.yml {NEBULA_RAW}/config.yml "
        "&& sudo nano /etc/nebula/config.yml",
    ),
    Step(
        "Run it as a service, with Nebula's own unit file",
        "sudo curl -fsSL -o /etc/systemd/system/nebula.service "
        f"{NEBULA_RAW}/service_scripts/nebula.service "
        "&& sudo systemctl daemon-reload && sudo systemctl enable --now nebula",
    ),
    Step(
        "After SSH over Nebula works, close SSH to the internet (allow it on nebula1 only)",
        close_ssh("nebula1"),
    ),
)

# Checked on 2026-11-17 against ufw's manual page (Ubuntu noble, ufw.8) and Debian's aideinit(8).
# SSH gets a rule of its own (SSH_RULE), so the last step and close_ssh can delete it alone. The
# last step reads the address from SSH_CLIENT, the address this session came from; outside an SSH
# session it is empty, ufw refuses the rule and the && keeps the public rule in place.
UFW_STEPS = (
    Step(
        "Allow what you need first: SSH and the web ports (change 22 if SSH uses another port)",
        f"sudo ufw allow {SSH_RULE} && sudo ufw allow proto tcp from any to any port 80,443",
    ),
    Step(
        "Block everything else coming in, then switch it on (it asks first when you are on SSH)",
        "sudo ufw default deny incoming && sudo ufw enable",
    ),
    Step(
        "Let SSH in from the address you are connected from, and no other. Keep this session "
        "open until a new login works. If your address changes, your host's web console still "
        "gets you in: allow the new address there. A tunnel (WireGuard, Tailscale) avoids this",
        'sudo ufw allow from "${SSH_CLIENT%% *}" to any port 22 proto tcp '
        f"&& sudo ufw delete allow {SSH_RULE}",
    ),
)

AIDE_STEPS = (
    Step("Install AIDE", "sudo apt install -y aide"),
    Step(
        "Record how the system files look now (this takes a few minutes; say yes when it asks "
        "to put the new list in place)",
        "sudo aideinit",
    ),
)

REGISTRY: tuple[Protection, ...] = (
    Protection(
        id="crowdsec",
        kind="protection",
        name="Ban IPs that hammer SSH (CrowdSec)",
        what="CrowdSec reads the SSH log and its firewall bouncer blocks addresses that keep "
        "guessing passwords or scanning. Both have to run: CrowdSec alone only decides.",
        inside=True,
        local_only=True,
        ram="~150 MB",
        steps=CROWDSEC_STEPS,
    ),
    Protection(
        id="fail2ban",
        kind="protection",
        name="Ban IPs that hammer SSH (fail2ban)",
        what="fail2ban reads the SSH log and bans addresses that keep failing to log in. The "
        "lighter alternative to CrowdSec: one of the two is enough. Verify checks that it is "
        "installed and its service is running.",
        inside=True,
        ram="~30 MB",
        steps=FAIL2BAN_STEPS,
    ),
    Protection(
        id="rate_limit",
        kind="protection",
        name="Rate limiting",
        what="Slows down anyone sending too many requests to the dashboard.",
        local_only=True,
        unavailable="Needs Caddy built with the caddy-ratelimit plugin, and SecFlash ships the "
        "official Caddy image. Logins already have their own per-address limit in the API.",
    ),
    Protection(
        id="backups",
        kind="protection",
        name="Nightly encrypted backups (restic)",
        what="infra/backup/backup.sh dumps the database every night, encrypts it with restic "
        "and sends it to a Storage Box. Verify reads when the last backup finished, and the "
        "watch alerts when that gets too old.",
        inside=True,
        local_only=True,
        ram="only while it runs",
        steps=BACKUP_STEPS,
        test_steps=RESTORE_TEST_STEPS,
    ),
    Protection(
        id="diun",
        kind="protection",
        name="Image-update alerts (Diun)",
        what="Diun checks once a day whether the images SecFlash runs have a newer release. "
        "SecFlash lists them here and sends each one to your alert channels. Nothing is "
        "updated by itself.",
        inside=True,
        local_only=True,
        ram="~40 MB",
        steps=DIUN_STEPS,
    ),
    Protection(
        id="auto_patches",
        kind="harden",
        name="Turn on automatic security patches",
        what="unattended-upgrades installs Debian and Ubuntu security updates every day. The "
        "watch alerts when it is turned off, stops running, or leaves updates or a reboot "
        "waiting.",
        inside=True,
        steps=(
            Step(
                "Install and switch on",
                "sudo apt install -y unattended-upgrades "
                "&& sudo dpkg-reconfigure -plow unattended-upgrades",
            ),
        ),
    ),
    Protection(
        id="ufw",
        kind="harden",
        name="Firewall (ufw)",
        what="ufw blocks everything coming in except the ports you allow, so a forgotten "
        "service stays out of reach. Ports that Docker publishes go around ufw: check those in "
        "your Compose file. Verify reads whether ufw is switched on.",
        inside=True,
        steps=UFW_STEPS,
    ),
    Protection(
        id="aide",
        kind="harden",
        name="Notice changed system files (AIDE)",
        what="AIDE records how the system files look today and shows which ones are different "
        "later. A break-in almost always changes files. Verify reads whether AIDE is installed "
        "and has its list.",
        inside=True,
        steps=AIDE_STEPS,
    ),
    Protection(
        id="ssh_keys_only",
        kind="harden",
        name="SSH: keys only",
        what="With passwords off, bots can't guess their way in. Add your key first.",
        inside=True,
        outside=True,
        steps=(
            Step(
                "Turn password login off, then reload SSH (keep this session open until a "
                "new key login works)",
                "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' "
                "| sudo tee /etc/ssh/sshd_config.d/10-secflash-keys-only.conf "
                "&& sudo sshd -t && sudo systemctl reload ssh",
            ),
        ),
    ),
    Protection(
        id="ssh_crypto",
        kind="harden",
        name="SSH: strong algorithms only",
        what="ssh-audit checks which key exchanges, ciphers and MACs the server offers; this "
        "keeps only the strong ones (OpenSSH 8.5 or newer).",
        outside=True,
        steps=(Step("Keep only strong algorithms, then reload SSH", SSH_CRYPTO),),
    ),
    Protection(
        id="ssh_wireguard",
        kind="harden",
        name="Move SSH off the public internet (WireGuard)",
        what="SSH only answers over a WireGuard tunnel, so the internet can't reach it at all. "
        "One tunnel is enough: this or one of the alternatives.",
        inside=True,
        outside=True,
        steps=(
            Step("Install WireGuard", "sudo apt install -y wireguard"),
            Step(
                "After the tunnel works, close SSH to the internet (allow it on wg0 only)",
                close_ssh("wg0"),
            ),
        ),
    ),
    Protection(
        id="ssh_tailscale",
        kind="harden",
        name="Move SSH off the public internet (Tailscale)",
        what="Keeps SSH and admin ports off the public internet like WireGuard, with less setup. "
        "Tailscale hosts the control service that connects your devices, so you rely on that "
        "company and need an account there.",
        inside=True,
        steps=TAILSCALE_STEPS,
        alternative_to="ssh_wireguard",
    ),
    Protection(
        id="ssh_headscale",
        kind="harden",
        name="Move SSH off the public internet (Headscale)",
        what="Keeps SSH and admin ports off the public internet with the Tailscale client and a "
        "self-hosted control service: you run that server yourself, with no Tailscale account. "
        "It needs an address your devices can reach.",
        inside=True,
        steps=HEADSCALE_STEPS,
        alternative_to="ssh_wireguard",
    ),
    Protection(
        id="ssh_nebula",
        kind="harden",
        name="Move SSH off the public internet (Nebula)",
        what="Keeps SSH and admin ports off the public internet. Fully self-run: you hold the "
        "certificates and run the lighthouse that helps devices find each other, with no "
        "outside service.",
        inside=True,
        steps=NEBULA_STEPS,
        alternative_to="ssh_wireguard",
    ),
)

BY_ID = {p.id: p for p in REGISTRY}


def applies(p: Protection, is_local: bool) -> bool:
    """Whether Verify can say anything about this item on this server."""
    if p.unavailable:
        return False
    if is_local:
        return True
    return p.outside and not p.local_only


def looks_outside(p: Protection, is_local: bool) -> bool:
    """Whether Verify looks from the internet. An alternative shows up on the inside only, but
    whether it did its job is the same question as WireGuard's: does SSH still answer?"""
    return p.outside or (is_local and bool(p.alternative_to))


def verifiable_ids(is_local: bool) -> list[str]:
    return [p.id for p in REGISTRY if applies(p, is_local)]
