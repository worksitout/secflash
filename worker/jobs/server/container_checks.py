"""What stands out in how a server's containers are set up: one finding per setting, naming the
containers. Stopped containers aren't blamed, and SecFlash's own containers aren't blamed for what
they need to do their job (EXPECTED).

Uses: core.findings. Used by: worker.jobs.server.machine.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from core.findings import Category, FindingIn, Severity

RESTART_LOOP = 5
RISKY_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE"}
# SecFlash's own containers: what each needs to do its job.
EXPECTED = {
    "zap-control": {"docker_socket"},
    "host-audit": {"pid_host", "host_root"},
}
OWN_NAME = re.compile(r"-(zap-control|host-audit)-\d+$")


@dataclass(frozen=True)
class ContainerCheck:
    flag: str
    test: Callable[[dict[str, Any]], bool]
    severity: Severity
    title: str
    summary: str
    fix: str


CONTAINER_CHECKS = (
    ContainerCheck(
        "privileged",
        lambda c: bool(c["privileged"]),
        Severity.medium,
        "Containers run privileged",
        "A privileged container has full control of the host; a break-in there is a break-in on "
        "the box.",
        "Remove privileged: true and add only the capabilities it needs.",
    ),
    ContainerCheck(
        "docker_socket",
        lambda c: bool(c["docker_socket"]),
        Severity.medium,
        "Containers can reach the Docker socket",
        "Whoever controls the socket is root on the host.",
        "Remove the mount, or put a socket proxy with a short allow-list in front.",
    ),
    ContainerCheck(
        "host_root",
        lambda c: bool(c["host_root"]),
        Severity.medium,
        "Containers have the host's whole disk mounted",
        "The container can read or change everything on the server.",
        "Mount only the folders it needs, read-only where possible.",
    ),
    ContainerCheck(
        "risky_caps",
        lambda c: bool(RISKY_CAPS & set(c["cap_add"])),
        Severity.medium,
        "Containers have powerful Linux capabilities",
        "SYS_ADMIN, SYS_PTRACE and SYS_MODULE are close to full control of the host.",
        "Remove the capability from cap_add if the container runs without it.",
    ),
    ContainerCheck(
        "restarting",
        lambda c: int(c["restart_count"]) >= RESTART_LOOP,
        Severity.medium,
        "Containers keep restarting",
        "Docker has restarted these several times, so something in them keeps crashing.",
        "Read the logs with docker logs <name>.",
    ),
    ContainerCheck(
        "oom_killed",
        lambda c: bool(c["oom_killed"]),
        Severity.medium,
        "Containers were killed for using too much memory",
        "The kernel or the container's cap stopped them.",
        "Raise the memory cap or find what grew.",
    ),
    ContainerCheck(
        "network_host",
        lambda c: bool(c["network_host"]),
        Severity.info,
        "Containers share the host's network",
        "Every port they open is open on the server, past Docker's own network.",
        "Use a normal Docker network and publish only the ports you need.",
    ),
    ContainerCheck(
        "pid_host",
        lambda c: bool(c["pid_host"]),
        Severity.info,
        "Containers can see the host's processes",
        "They can read what every process on the box is doing.",
        "Remove pid: host unless the container needs it.",
    ),
    ContainerCheck(
        "runs_as_root",
        lambda c: bool(c["runs_as_root"]),
        Severity.info,
        "Containers run as root",
        "A hole in the app gives root inside the container, which makes escaping easier.",
        "Set a USER in the image or user: in the compose file.",
    ),
    ContainerCheck(
        "no_memory_limit",
        lambda c: c["memory_limit_mb"] is None,
        Severity.info,
        "Containers have no memory cap",
        "One leak can use all the server's memory and take everything else down.",
        "Set mem_limit in the compose file.",
    ),
    ContainerCheck(
        "no_log_rotation",
        lambda c: not c["log_rotation"],
        Severity.info,
        "Container logs grow without limit",
        "Logs can slowly fill the disk.",
        'Set "log-opts": {"max-size": "10m", "max-file": "3"} in /etc/docker/daemon.json.',
    ),
)


def _expected(container: dict[str, Any], flag: str) -> bool:
    m = OWN_NAME.search(str(container["name"]))
    return m is not None and flag in EXPECTED[m.group(1)]


def container_findings(rows: list[dict[str, Any]], host: str) -> list[FindingIn]:
    running = [c for c in rows if c["running"]]
    out: list[FindingIn] = []
    for check in CONTAINER_CHECKS:
        hit = [str(c["name"]) for c in running if check.test(c) and not _expected(c, check.flag)]
        if hit:
            out.append(
                FindingIn(
                    check_id=f"server.container.{check.flag}",
                    category=Category.security,
                    severity=check.severity,
                    title=check.title,
                    location=host,
                    summary=f"{check.summary} Containers: {', '.join(hit)}.",
                    evidence={"containers": hit},
                    fix=check.fix,
                )
            )
    return out
