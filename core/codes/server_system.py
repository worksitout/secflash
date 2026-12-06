"""The rest of the server codes (SF-SRV, group in core.codes.server): containers, the system and
its updates, machine health and the inside checks (AIDE, Lynis), with our preset text. Lynis has
hundreds of tests, so they share one code and keep one row each, with its own text.
Uses: core.codes.model, core.codes.server (refs, labels). Used by: core.codes.
"""

from core.codes.model import Code, Preset, Snippet
from core.codes.server import MISCONFIG, OWASP_DOCKER_REF

DOCKER_RUN_REF = (
    "Docker: container run reference",
    "https://docs.docker.com/reference/cli/docker/container/run/",
)
DOCKER_SECURITY_REF = ("Docker: security", "https://docs.docker.com/engine/security/")
DOCKER_LIMITS_REF = (
    "Docker: resource limits",
    "https://docs.docker.com/engine/containers/resource_constraints/",
)
DOCKER_LOG_REF = (
    "Docker: json-file logging",
    "https://docs.docker.com/engine/logging/drivers/json-file/",
)
UBUNTU_RELEASES_REF = ("Ubuntu release cycle", "https://ubuntu.com/about/release-cycle")
DEBIAN_LTS_REF = ("Debian LTS", "https://wiki.debian.org/LTS")
LIVEPATCH_REF = ("Ubuntu: Livepatch", "https://ubuntu.com/security/livepatch")
UBUNTU_NOTICES_REF = ("Ubuntu security notices", "https://ubuntu.com/security/notices")
DEBIAN_SECURITY_REF = ("Debian security", "https://www.debian.org/security/")
DOCKER_PRUNE_REF = (
    "Docker: system prune",
    "https://docs.docker.com/reference/cli/docker/system/prune/",
)
LYNIS_REF = ("Lynis", "https://cisofy.com/lynis/")
AIDE_REF = ("AIDE", "https://aide.github.io/")
OOM_REF = (
    "Linux: out of memory handling",
    "https://www.kernel.org/doc/gorman/html/understand/understand016.html",
)

SUPPLY_CHAIN = ("A03",)  # OWASP Top 10:2025 Software Supply Chain Failures
ROOT_RIGHTS = 250  # CWE: execution with unnecessary privileges
THEN_MARK = "If you checked and it needs this, mark it as expected."

MEMORY_CAP = Snippet("compose", "services:\n  app:\n    mem_limit: 512m")
LOG_ROTATION = Snippet(
    "/etc/docker/daemon.json",
    '{\n  "log-driver": "json-file",\n  "log-opts": { "max-size": "10m", "max-file": "3" }\n}',
)
RUN_AS_USER = Snippet("compose", 'services:\n  app:\n    user: "1000:1000"')


def _container(
    number: int,
    flag: str,
    name: str,
    preset: Preset,
    *,
    security: bool = True,
    cwe: tuple[int, ...] = (),
    attack: tuple[str, ...] = (),
) -> Code:
    return Code(
        f"SF-SRV-{number}",
        name,
        (f"server.container.{flag}",),
        owasp=MISCONFIG if security else (),
        cwe=cwe,
        attack=attack,
        preset=preset,
    )


CONTAINERS: tuple[Code, ...] = (
    _container(
        401,
        "privileged",
        "Containers run privileged",
        Preset(
            why="A privileged container has full control of the host, so a break-in there is a "
            "break-in on the box. It gets every kernel capability and all of the host's devices, "
            "so it can mount the host's disk from inside.",
            steps=(
                "Remove privileged: true from the compose file.",
                "Add only the capabilities it needs with cap_add.",
                "Start it again and check it still works.",
            ),
            false_alarm="Some system tools really need it. " + THEN_MARK,
            refs=(DOCKER_RUN_REF, OWASP_DOCKER_REF),
        ),
        cwe=(ROOT_RIGHTS,),
        attack=("T1611",),
    ),
    _container(
        402,
        "docker_socket",
        "Containers can reach the Docker socket",
        Preset(
            why="Whoever controls the Docker socket is root on the host, and this container has "
            "it. A hole in the app inside becomes control of the whole box.",
            steps=(
                "Remove the mount of /var/run/docker.sock.",
                "If it has to stay, put a socket proxy with a short allow-list in front.",
            ),
            false_alarm="Tools like Watchtower, Traefik or Portainer use the socket by design. "
            + THEN_MARK,
            refs=(OWASP_DOCKER_REF, DOCKER_SECURITY_REF),
        ),
        cwe=(ROOT_RIGHTS,),
        attack=("T1609", "T1611"),
    ),
    _container(
        403,
        "host_root",
        "Containers have the host's whole disk mounted",
        Preset(
            why="This container can read or change every file on the server. That includes SSH "
            "keys, passwords and the other apps' data.",
            steps=(
                "Mount only the folders it needs.",
                "Add :ro to the ones it only reads.",
            ),
            snippet=Snippet("compose", "volumes:\n  - ./data:/data:ro"),
            false_alarm="A monitoring agent may need the host's files read-only. " + THEN_MARK,
            refs=(OWASP_DOCKER_REF,),
        ),
        cwe=(ROOT_RIGHTS,),
        attack=("T1611",),
    ),
    _container(
        404,
        "risky_caps",
        "Containers have powerful Linux capabilities",
        Preset(
            why="SYS_ADMIN, SYS_PTRACE and SYS_MODULE are close to full control of the host. A "
            "container that holds one has a much easier way out.",
            steps=(
                "Remove the capability from cap_add.",
                "Start the container and see if it still works without it.",
            ),
            false_alarm="Debuggers and VPN containers can have a real need. " + THEN_MARK,
            refs=(DOCKER_RUN_REF, OWASP_DOCKER_REF),
        ),
        cwe=(ROOT_RIGHTS,),
        attack=("T1611",),
    ),
    _container(
        405,
        "restarting",
        "Containers keep restarting",
        Preset(
            why="Docker has restarted these several times, so something in them keeps crashing. "
            "Your app may be going up and down without any alert from outside.",
            steps=(
                "Read the logs: docker logs <name>",
                "Fix what stops it: often a missing setting or a database it can't reach.",
                "Check memory too, if it was killed for using too much.",
            ),
            false_alarm="The count stays after a crash you've fixed, until the container is made "
            "again.",
            refs=(DOCKER_RUN_REF,),
        ),
        security=False,
    ),
    _container(
        406,
        "oom_killed",
        "Containers were killed for using too much memory",
        Preset(
            why="The kernel or the container's cap stopped these for using too much memory. What "
            "they were doing was cut off, and they can lose work that wasn't saved.",
            steps=(
                "Look at what grew: docker stats",
                "Raise the cap, or fix the leak if the use keeps climbing.",
            ),
            false_alarm="This shows the last stop only: it may be an old one you already fixed.",
            refs=(DOCKER_LIMITS_REF,),
        ),
        security=False,
    ),
    _container(
        407,
        "network_host",
        "Containers share the host's network",
        Preset(
            why="Every port these containers open is open on the server, past Docker's own "
            "network. They can also reach what listens on 127.0.0.1 on the box.",
            steps=(
                "Remove network_mode: host.",
                "Use a normal Docker network and publish only the ports you need.",
            ),
            false_alarm="Some monitoring and VPN containers need it. " + THEN_MARK,
            refs=(DOCKER_RUN_REF,),
        ),
    ),
    _container(
        408,
        "pid_host",
        "Containers can see the host's processes",
        Preset(
            why="These containers can read what every process on the box is doing. Command lines "
            "and environment details can hold passwords.",
            steps=("Remove pid: host from the compose file.", "Start it again and check it works."),
            false_alarm="Monitoring agents use it to see the whole box. " + THEN_MARK,
            refs=(DOCKER_RUN_REF,),
        ),
    ),
    _container(
        409,
        "runs_as_root",
        "Containers run as root",
        Preset(
            why="A hole in the app gives root inside the container, which makes escaping easier. "
            "Most apps don't need it.",
            steps=(
                "Set a USER in the image, or user: in the compose file.",
                "Fix the owner of any folder the app writes to.",
            ),
            snippet=RUN_AS_USER,
            false_alarm="Many official images start as root and drop rights themselves, which "
            "looks the same from outside.",
            refs=(OWASP_DOCKER_REF,),
        ),
        cwe=(ROOT_RIGHTS,),
    ),
    _container(
        410,
        "no_memory_limit",
        "Containers have no memory cap",
        Preset(
            why="One leak can use all the server's memory and take everything else down. A cap "
            "stops the one container instead of the whole box.",
            steps=(
                "Look at what it uses today: docker stats",
                "Set mem_limit a little above that in the compose file.",
            ),
            snippet=MEMORY_CAP,
            false_alarm="On a box that runs one app, a cap protects less.",
            refs=(DOCKER_LIMITS_REF,),
        ),
        security=False,
    ),
    _container(
        411,
        "no_log_rotation",
        "Container logs grow without limit",
        Preset(
            why="Docker keeps each container's log forever unless told otherwise, so logs can "
            "slowly fill the disk. A full disk stops the database and every app on the box.",
            steps=(
                "Add the log options to /etc/docker/daemon.json.",
                "Restart Docker.",
                "Make the containers again: the setting only reaches new ones.",
            ),
            snippet=LOG_ROTATION,
            false_alarm="A container that logs almost nothing won't fill a disk any time soon.",
            refs=(DOCKER_LOG_REF,),
        ),
        security=False,
    ),
)

SYSTEM_HEALTH_INSIDE: tuple[Code, ...] = (
    Code(
        "SF-SRV-501",
        "The server needs a reboot",
        ("server.reboot_needed",),
        owasp=SUPPLY_CHAIN,
        cwe=(1395,),
        preset=Preset(
            why="A newer kernel is installed but the old one is still running, so its security "
            "fixes don't apply yet. Updates alone never restart the kernel.",
            steps=(
                "Pick a quiet moment: your apps go down for a minute or two.",
                "Reboot: sudo reboot",
                "Check the apps came back, and that the audit no longer shows this.",
            ),
            false_alarm="Live patching can fix kernel holes with no reboot, but the version "
            "shown stays old until you do reboot.",
            refs=(LIVEPATCH_REF,),
        ),
    ),
    Code(
        "SF-SRV-502",
        "System past or near its end of support",
        ("server.os_eol",),
        owasp=SUPPLY_CHAIN,
        cwe=(1104,),
        preset=Preset(
            why="This Linux release stops getting free security updates on the date shown. After "
            "that, new holes in the system stay open for good.",
            steps=(
                "Take a backup you've tested.",
                "Upgrade to a supported release, or move the apps to a new server.",
                "Run the audit again to confirm.",
            ),
            false_alarm="Paid extended support such as Ubuntu Pro goes on past this date, and "
            "SecFlash doesn't count it. If you have it, mark this as expected.",
            refs=(UBUNTU_RELEASES_REF, DEBIAN_LTS_REF),
        ),
    ),
    Code(
        "SF-SRV-503",
        "Package with a security fix waiting",
        ("server.package.",),
        attack=("T1068",),
        owasp=SUPPLY_CHAIN,
        cwe=(1395,),
        preset=Preset(
            why="A package on this server has a serious security hole, and a fix is ready to "
            "install. The worst ones are marked when attackers are already using them.",
            steps=(
                "Run the command on the finding.",
                "Restart what uses the package, or reboot after a kernel update.",
                "Turn on automatic security updates so this stays short.",
            ),
            false_alarm="A package that's installed but not used is a lower risk, though the fix "
            "costs little.",
            refs=(UBUNTU_NOTICES_REF, DEBIAN_SECURITY_REF),
        ),
    ),
    Code(
        "SF-SRV-504",
        "More packages with lesser fixes",
        ("server.packages.other",),
        attack=("T1068",),
        owasp=SUPPLY_CHAIN,
        cwe=(1395,),
        preset=Preset(
            why="Some packages have security fixes rated medium or low. They rarely matter one "
            "by one, but they add up if updates aren't running.",
            steps=(
                "Install them: sudo apt update && sudo apt upgrade",
                "Keep automatic security updates on.",
            ),
            false_alarm="It's a count, not an alarm: a few waiting on a normal week is usual.",
            refs=(UBUNTU_NOTICES_REF, DEBIAN_SECURITY_REF),
        ),
    ),
    Code(
        "SF-SRV-601",
        "Disk nearly full",
        ("server.disk_full.",),
        preset=Preset(
            why="A full disk stops the database and every app on the box from writing. Things "
            "tend to fail in odd ways, and a database can need repair afterwards.",
            steps=(
                "See what's large: sudo du -xh --max-depth=2 / | sort -h | tail",
                "Clear old Docker data: docker system prune",
                "Rotate logs, or make the disk bigger.",
            ),
            false_alarm="A small read-only or temporary mount can sit near full all the time: "
            "mark it as expected.",
            refs=(DOCKER_PRUNE_REF, DOCKER_LOG_REF),
        ),
    ),
    Code(
        "SF-SRV-602",
        "Memory running out",
        ("server.memory_low",),
        preset=Preset(
            why="Memory is almost used up, and when it runs out the kernel kills processes to "
            "free it. That can be your database, at any moment.",
            steps=(
                "Find the biggest container under Machine health.",
                "Cap it, or fix what's growing.",
                "Add memory or swap if the box is just too small.",
            ),
            false_alarm="A build or backup can cause a short spike. The health check reads "
            "again every few minutes.",
            refs=(OOM_REF, DOCKER_LIMITS_REF),
        ),
    ),
    Code(
        "SF-SRV-603",
        "Out of memory since the last boot",
        ("server.oom_kills",),
        preset=Preset(
            why="The kernel has had to kill processes to free memory since the last boot. Whatever "
            "it stopped may have lost work or restarted without anyone noticing.",
            steps=(
                "Look at the biggest containers under Machine health.",
                "See what was killed: sudo dmesg | grep -i 'out of memory'",
                "Cap what grew, or add memory.",
            ),
            false_alarm="The count goes back only with a reboot, so an old event you've fixed "
            "stays here until then.",
            refs=(OOM_REF,),
        ),
    ),
    Code(
        "SF-SRV-604",
        "CPU load",
        ("server.cpu_busy",),
        preset=Preset(
            why="The processor has had more work than it can do for 15 minutes. Every app on the "
            "box answers slower, and checks can start to time out.",
            steps=(
                "See what uses it: top, or the biggest containers under Machine health.",
                "Cap that container, or fix what's looping.",
                "Add processors if the box is just too small.",
            ),
            false_alarm="A build, a backup or a scan keeps it busy for a while. The health check "
            "reads again every few minutes.",
            refs=(DOCKER_LIMITS_REF,),
        ),
    ),
    Code(
        "SF-SRV-701",
        "System files changed since the last audit",
        ("server.aide.files_changed",),
        attack=("T1554",),
        owasp=("A08",),
        cwe=(353,),
        preset=Preset(
            why="Files in /etc, the system programs, /boot or root's SSH keys changed since the "
            "last audit. Attackers change exactly these to stay in, though updates do too.",
            steps=(
                "Read the paths on the finding.",
                "Match them to what you did: an apt upgrade or your own config edit is fine.",
                "Look hard at an unknown SSH key, cron job or changed program.",
            ),
            false_alarm="Often: updates and your own edits cause this. The next audit compares "
            "against this one, so explained changes go away.",
            refs=(AIDE_REF,),
        ),
    ),
    Code(
        "SF-SRV-702",
        "Lynis hardening advice",
        ("server.lynis.",),
        catch_all=True,
        preset=Preset(
            why="Lynis found something on this box to tighten, from its list of hardening tests. "
            "Warnings need a look soon, and suggestions are good to know. Each test keeps its own "
            "row with Lynis's words.",
            steps=(
                "Read what the finding says, and its link for that test.",
                "Make the change if it fits your server.",
                "Run the audit again: the hardening score moves with it.",
            ),
            false_alarm="Lynis is a general checklist, and some advice doesn't fit a small "
            "single-purpose server: mark those as expected.",
            refs=(LYNIS_REF,),
        ),
    ),
)
