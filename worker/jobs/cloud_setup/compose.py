"""Reads a compose file as YAML (safe loading, nothing started): a privileged service, the Docker
socket mounted, a database port published to every address, a service with no memory limit, and
an image with no fixed version. A value with a ${VARIABLE} in the part that decides is left alone:
the file can't say what it becomes.
Uses: worker.jobs.yaml_load (PyYAML, safe loading), .dockerfile (unpinned), .model.
Used by: worker.jobs.cloud_setup, tests/test_cloud_setup_containers.py.
"""

import re
from typing import Any

import yaml

from worker.jobs import yaml_load
from worker.jobs.cloud_setup.dockerfile import unpinned
from worker.jobs.cloud_setup.model import Place

PRIVILEGED, SOCKET, DB_PORT, NO_MEMORY, IMAGE = (
    "privileged",
    "docker_socket",
    "db_port",
    "no_memory_limit",
    "image_unpinned",
)
_NAME = re.compile(r"(?i)^(docker-)?compose([.-][\w.-]+)?\.ya?ml$")
# The port a database listens on inside its container, and what it is.
DATABASE_PORTS = {
    5432: "PostgreSQL",
    3306: "MySQL or MariaDB",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    5984: "CouchDB",
    1433: "SQL Server",
    11211: "Memcached",
}
_EVERY_ADDRESS = {"", "0.0.0.0", "::", "[::]"}  # noqa: S104 (compared, never bound)


def is_compose(rel: str) -> bool:
    return bool(_NAME.match(rel.rsplit("/", 1)[-1]))


def load(text: str) -> dict[str, Any] | None:
    """The file's services by name; None when it isn't YAML a compose file could be."""
    try:
        doc = yaml_load.safe_load(text)
    except (yaml.YAMLError, RecursionError):
        return None
    if not isinstance(doc, dict):
        return None
    services = doc.get("services")
    if services is None:
        return {}
    if not isinstance(services, dict):
        return None
    return {str(k): v for k, v in services.items() if isinstance(v, dict)}


def _line(text: str, needle: str, start: int = 0) -> int:
    at = text.find(needle, start) if needle else -1
    return text.count("\n", 0, at) + 1 if at >= 0 else 0


def _service_at(text: str, name: str) -> int:
    """Where a service's block starts in the text (an offset), 0 when it can't be found."""
    found = re.search(rf"(?m)^\s+['\"]?{re.escape(name)}['\"]?\s*:", text)
    return found.start() if found else 0


def images(text: str, services: dict[str, Any]) -> list[tuple[str, int, str]]:
    """(service, line, image) of each service that runs an image by its name (not one the file
    builds); a name with a ${VARIABLE} in it is left out, it says nothing until deployed."""
    out = []
    for name, service in services.items():
        image = service.get("image")
        if isinstance(image, str) and image.strip() and "$" not in image and "build" not in service:
            out.append((name, _line(text, image, _service_at(text, name)), image.strip()))
    return out


def _published(port: Any) -> tuple[str, int] | None:
    """(host address, container port) of a published port; None when it isn't published to a
    fixed host port, or holds a variable."""
    if isinstance(port, dict):
        if port.get("published") in (None, "") or str(port.get("mode", "")) == "host":
            return None
        ip, target = str(port.get("host_ip") or ""), str(port.get("target", ""))
    else:
        parts = str(port).split("/")[0].rsplit(":", 2)
        if len(parts) < 2:
            return None  # container port only: Docker picks a host port
        ip, target = (parts[0] if len(parts) == 3 else ""), parts[-1]
    if "$" in ip or not target.isdigit():
        return None
    return ip, int(target)


def _socket(volume: Any) -> bool:
    source = volume.get("source", "") if isinstance(volume, dict) else str(volume).split(":")[0]
    return str(source).rstrip("/").endswith("docker.sock")


def _limited(service: dict[str, Any]) -> bool:
    deploy = service.get("deploy")
    limits = (
        ((deploy or {}).get("resources") or {}).get("limits") if isinstance(deploy, dict) else {}
    )
    return bool(service.get("mem_limit") or (isinstance(limits, dict) and limits.get("memory")))


def checks(text: str, services: dict[str, Any]) -> dict[str, list[Place]]:
    """What the five checks find in one compose file, by kind."""
    out: dict[str, list[Place]] = {k: [] for k in (PRIVILEGED, SOCKET, DB_PORT, NO_MEMORY, IMAGE)}
    for name, service in services.items():
        at = _service_at(text, name)
        head = text.count("\n", 0, at) + 1 if at else 0
        if service.get("privileged") is True:
            out[PRIVILEGED].append(Place(_line(text, "privileged", at) or head, f"service {name}"))
        volumes = service.get("volumes")
        if isinstance(volumes, list) and any(_socket(v) for v in volumes):
            out[SOCKET].append(Place(_line(text, "docker.sock", at) or head, f"service {name}"))
        ports = service.get("ports")
        for port in ports if isinstance(ports, list) else []:
            found = _published(port)
            if found and found[0] in _EVERY_ADDRESS and found[1] in DATABASE_PORTS:
                written = str(port) if not isinstance(port, dict) else str(port.get("published"))
                what = f"service {name}: {DATABASE_PORTS[found[1]]} on port {found[1]}"
                out[DB_PORT].append(Place(_line(text, written, at) or head, what))
        if not _limited(service):
            out[NO_MEMORY].append(Place(head, f"service {name}"))
        image = service.get("image")
        named = isinstance(image, str) and "$" not in image and "build" not in service
        if named and unpinned(image):
            out[IMAGE].append(Place(_line(text, image, at) or head, f"service {name}: {image}"))
    return out
