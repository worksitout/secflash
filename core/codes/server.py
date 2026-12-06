"""SF codes for server audits and health (SF-SRV), with our preset text: this file has open ports,
SSH and accounts, core.codes.server_system has containers, the system, machine health and the
inside checks. Check ids can carry a port, a mount or a package after a stable prefix, so those
codes match on the prefix. Server findings aren't report findings, so this group sits outside
core.codes.GROUPS. Uses: core.codes.model. Used by: core.codes, core.codes.server_system.
"""

from core.codes.model import Code, Group, Preset, Snippet, Subgroup

SERVER_GROUP = Group(
    "server",
    "SRV",
    "Server",
    (
        Subgroup(100, "Open ports"),
        Subgroup(200, "SSH"),
        Subgroup(300, "Accounts"),
        Subgroup(400, "Containers"),
        Subgroup(500, "System and updates"),
        Subgroup(600, "Machine health"),
        Subgroup(700, "Inside checks"),
    ),
)

SSHD_REF = ("OpenSSH: sshd_config", "https://man.openbsd.org/sshd_config")
SSH_AUDIT_REF = ("ssh-audit", "https://github.com/jtesta/ssh-audit")
SSH_KEYS_REF = ("OpenSSH: authorized_keys", "https://man.openbsd.org/sshd")
NGINX_REF = (
    "nginx: how it picks a server",
    "https://nginx.org/en/docs/http/request_processing.html",
)
PASSWD_REF = ("Linux: the passwd file", "https://man7.org/linux/man-pages/man5/passwd.5.html")
SHADOW_REF = ("Linux: the shadow file", "https://man7.org/linux/man-pages/man5/shadow.5.html")
SUDOERS_REF = ("Linux: the sudoers file", "https://man7.org/linux/man-pages/man5/sudoers.5.html")
DOCKER_UFW_REF = (
    "Docker: packet filtering and firewalls",
    "https://docs.docker.com/engine/network/packet-filtering-firewalls/",
)
DOCKER_GROUP_REF = (
    "Docker: Linux post-install steps",
    "https://docs.docker.com/engine/install/linux-postinstall/",
)
OWASP_DOCKER_REF = (
    "OWASP: Docker security cheat sheet",
    "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html",
)

MISCONFIG = ("A02",)  # OWASP Top 10:2025 Security Misconfiguration
CRYPTO = ("A04",)  # Cryptographic Failures
AUTH = ("A07",)  # Authentication Failures
OPEN_TO_ALL = 1327  # CWE: binding to an unrestricted address

LOCAL_BIND = Snippet("compose", 'ports:\n  - "127.0.0.1:5432:5432"')
SSHD_DROP_IN = "/etc/ssh/sshd_config.d/10-secflash-crypto.conf"
CHECK_CONFIG = "Check the config and reload: sudo sshd -t && sudo systemctl reload ssh"


def _ssh_crypto(number: int, kind: str, name: str, directive: str, example: str) -> Code:
    """One code per part of SSH's crypto: the same trouble and fix, in another directive."""
    return Code(
        f"SF-SRV-{number}",
        f"SSH offers weak {name} algorithms",
        (f"server.ssh_audit.{kind}",),
        attack=("T1557",),
        owasp=CRYPTO,
        cwe=(327,),
        preset=Preset(
            why=f"The server still offers {name} algorithms that are broken or marked weak. A "
            "client that picks one, or an attacker in the middle forcing it, gets a connection "
            "that can be weakened. Modern SSH clients don't need them.",
            steps=(
                f"Take the names from the finding and add them to {directive} with a minus "
                f"in front, in {SSHD_DROP_IN}.",
                "Keep your current session open while you test a new one.",
                CHECK_CONFIG,
            ),
            snippet=Snippet(SSHD_DROP_IN, f"{directive} -{example}"),
            false_alarm="ssh-audit also fails what's only weak, such as NIST curves: those show "
            "as Good to know. Very old clients may need them.",
            refs=(SSHD_REF, SSH_AUDIT_REF),
        ),
    )


PORTS_SSH_ACCOUNTS: tuple[Code, ...] = (
    Code(
        "SF-SRV-101",
        "Risky service open to the internet",
        ("server.port_open.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="A service that should stay private answers from the internet. Databases, "
            "Docker's API and admin panels are what automated scanners try first, and some of "
            "them have no password by default.",
            steps=(
                "Close the port in your host's firewall or with ufw.",
                "Or bind the service to 127.0.0.1 so only the box can reach it.",
                "To reach it yourself, use an SSH tunnel or WireGuard.",
                "Run the audit again to confirm.",
            ),
            snippet=LOCAL_BIND,
            false_alarm="A service that has to be public, with strong login and TLS, can be "
            "marked as expected. That's rare for a database.",
            refs=(DOCKER_UFW_REF,),
        ),
    ),
    Code(
        "SF-SRV-102",
        "Port reachable from outside",
        ("server.port_exposed.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="Something on this server listens on every address, and the port answers from "
            "outside. Docker's published ports go around ufw, so a container can be public even "
            "when the firewall on the box looks closed.",
            steps=(
                "Work out what it is: the finding names the container when Docker publishes it.",
                "If it shouldn't be public, bind it to 127.0.0.1.",
                "Or close it in your host's firewall, which Docker can't go around.",
            ),
            snippet=LOCAL_BIND,
            false_alarm="A port you meant to publish, such as a game server or a mail server, "
            "can be marked as expected.",
            refs=(DOCKER_UFW_REF,),
        ),
    ),
    Code(
        "SF-SRV-103",
        "Unexpected port open",
        ("server.port_unexpected.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="A port other than web and SSH accepts connections from outside. One you didn't "
            "open on purpose needs a look.",
            steps=(
                "Find what's behind it on the box: sudo ss -ltnp",
                "If it shouldn't be public, close it in the firewall or bind it to 127.0.0.1.",
                "If you can't explain a new port, treat it as a possible break-in.",
            ),
            false_alarm="A port you opened on purpose can be marked as expected.",
            refs=(DOCKER_UFW_REF,),
        ),
    ),
    Code(
        "SF-SRV-104",
        "Port open on IPv6 but not on IPv4",
        ("server.port_ipv6_only.",),
        attack=("T1133",),
        owasp=MISCONFIG,
        cwe=(OPEN_TO_ALL,),
        preset=Preset(
            why="This port answers on IPv6 but not on IPv4, which usually means the firewall was "
            "only set up for one of them. It's easy to miss because most testing happens on IPv4.",
            steps=(
                "With ufw, set IPV6=yes in /etc/default/ufw and reload it.",
                "In a cloud firewall, add the same rule for ::/0 as for 0.0.0.0/0.",
                "Run the audit again to confirm.",
            ),
            false_alarm="A service you only run on IPv6 on purpose can be marked as expected.",
            refs=(DOCKER_UFW_REF,),
        ),
    ),
    Code(
        "SF-SRV-105",
        "Site answers on the server's bare IP",
        ("server.bare_ip_site",),
        owasp=MISCONFIG,
        preset=Preset(
            why="Visiting the server's IP with no host name shows a page, so an app behind "
            "Cloudflare or a firewall may be reachable around it. Bots scan bare addresses all "
            "day, and this tells them what runs here.",
            steps=(
                "Make the default site return nothing, so only your real host names answer.",
                "Accept web traffic only from your CDN's addresses, if you use one.",
            ),
            snippet=Snippet(
                "nginx",
                "server {\n  listen 80 default_server;\n  server_name _;\n  return 444;\n}",
            ),
            false_alarm="A plain default page that gives nothing away is low risk, and a box "
            "with no CDN in front has nothing to go around.",
            refs=(NGINX_REF,),
        ),
    ),
    Code(
        "SF-SRV-201",
        "SSH accepts password logins",
        ("server.ssh_password_login",),
        attack=("T1110",),
        owasp=AUTH,
        cwe=(307,),
        preset=Preset(
            why="The server offers password login over SSH, so bots can keep guessing passwords. "
            "Every public SSH port gets these tries all day. Keys can't be guessed that way.",
            steps=(
                "Check that your SSH key logs in, and keep that session open.",
                "Set PasswordAuthentication no and KbdInteractiveAuthentication no.",
                CHECK_CONFIG,
            ),
            snippet=Snippet(
                "/etc/ssh/sshd_config",
                "PasswordAuthentication no\nKbdInteractiveAuthentication no",
            ),
            false_alarm="A server that uses keyboard-interactive only for a one-time code looks "
            "the same from outside.",
            refs=(SSHD_REF,),
        ),
    ),
    _ssh_crypto(202, "kex", "key exchange", "KexAlgorithms", "diffie-hellman-group14-sha1"),
    _ssh_crypto(203, "hostkey", "host key", "HostKeyAlgorithms", "ssh-rsa"),
    _ssh_crypto(204, "cipher", "cipher", "Ciphers", "3des-cbc"),
    _ssh_crypto(205, "mac", "MAC", "MACs", "hmac-sha1"),
    Code(
        "SF-SRV-206",
        "SSH version matches known CVEs",
        ("server.ssh_audit.cves",),
        attack=("T1190",),
        owasp=("A03",),
        cwe=(1395,),
        preset=Preset(
            why="The version in the SSH banner matches known security holes. Debian and Ubuntu "
            "fix holes without changing that version, so the match alone doesn't prove the hole "
            "is there.",
            steps=(
                "Install updates: sudo apt update && sudo apt upgrade",
                "Look the CVEs up in your distribution's notices if you want to be sure.",
                "Keep automatic security updates on.",
            ),
            false_alarm="Often. An up-to-date Debian or Ubuntu box still shows these, because the "
            "match reads the version text only.",
            refs=(SSH_AUDIT_REF,),
        ),
    ),
    Code(
        "SF-SRV-207",
        "SSH host key changed",
        ("server.ssh_hostkey_changed",),
        attack=("T1557",),
        owasp=("A08",),
        preset=Preset(
            why="The key this server proves itself with is different from the last audit. A "
            "reinstall changes it, and so does something else answering at this address.",
            steps=(
                "On the box, read the key: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
                "Compare it with the evidence on the finding.",
                "If you can't explain the change, don't log in with a password until you can.",
            ),
            false_alarm="A reinstall or a rebuilt image does this. The next audit takes the new "
            "key as normal.",
            refs=(SSHD_REF,),
        ),
    ),
    Code(
        "SF-SRV-208",
        "New SSH key can log in",
        ("server.ssh_key_new",),
        attack=("T1098.004",),
        owasp=("A09",),
        preset=Preset(
            why="An SSH key was added since the last audit, so someone new can log in. Attackers "
            "add one to keep a way in after the first break-in is fixed.",
            steps=(
                "Compare it with your own: ssh-keygen -lf ~/.ssh/id_ed25519.pub",
                "Remove any key you don't know from that user's authorized_keys.",
                "If you find one, check for other changes and rotate what the box could reach.",
            ),
            false_alarm="A key you or a teammate just added, or one a deploy tool put there.",
            refs=(SSH_KEYS_REF,),
        ),
    ),
    Code(
        "SF-SRV-301",
        "Another account has full root rights",
        ("server.account.uid0",),
        attack=("T1136.001",),
        owasp=("A01",),
        cwe=(269,),
        preset=Preset(
            why="An account besides root has user ID 0, which makes it root under another name. "
            "Attackers add these to stay in, because they're easy to miss in a list of users.",
            steps=(
                "Check whether you made it, in /etc/passwd.",
                "If you didn't, treat the box as broken into: build a new one and rotate secrets.",
                "If you did, remove it: sudo userdel <name>",
            ),
            false_alarm="Only if you made a second root name on purpose, which few setups need.",
            refs=(PASSWD_REF,),
        ),
    ),
    Code(
        "SF-SRV-302",
        "Accounts with an empty password",
        ("server.account.empty_password",),
        attack=("T1078.003",),
        owasp=AUTH,
        cwe=(258,),
        preset=Preset(
            why="These accounts have no password at all, so anyone who reaches a login prompt can "
            "use them. A locked account shows differently, so this one is really open.",
            steps=(
                "Lock each one: sudo passwd -l <name>",
                "Remove accounts nobody uses: sudo userdel <name>",
            ),
            false_alarm="Rarely. An account with no login shell can't log in, but lock it anyway.",
            refs=(SHADOW_REF,),
        ),
    ),
    Code(
        "SF-SRV-303",
        "sudo works without a password",
        ("server.account.nopasswd",),
        attack=("T1548.003",),
        owasp=("A01",),
        cwe=(269,),
        preset=Preset(
            why="These accounts can become root with no password, so anyone who gets in as them "
            "is root at once. It's common on cloud images, which set it up for the first login.",
            steps=(
                "Set a password for the account first, or sudo will have nothing to ask for.",
                "Find the line with NOPASSWD in /etc/sudoers.d.",
                "Remove it if you don't need it, with sudo visudo -f so a typo can't lock you out.",
            ),
            false_alarm="An account made for automation may need it. Limit that account to the "
            "commands it runs.",
            refs=(SUDOERS_REF,),
        ),
    ),
    Code(
        "SF-SRV-304",
        "Accounts in the docker group can become root",
        ("server.account.docker_group",),
        attack=("T1611",),
        owasp=("A01",),
        cwe=(269,),
        preset=Preset(
            why="Members of the docker group can run a container that mounts the whole host, "
            "which makes them root in all but name. Docker says so in its own install guide.",
            steps=(
                "Keep only the people you'd give root to.",
                "Remove the rest: sudo gpasswd -d <name> docker",
            ),
            false_alarm="A deploy account you already trust like root can stay: mark it as "
            "expected.",
            refs=(DOCKER_GROUP_REF, OWASP_DOCKER_REF),
        ),
    ),
)
