"""Containers on the host, read from Docker's own files (no Docker socket): how each one is set up
and how it is doing. Only named fields are copied out, so a container's environment, command and
labels (which hold real secrets in plain text) never leave this module. Health check status isn't
read: Docker doesn't keep it current in these files (a healthy container still said "starting").

Uses: hostfiles. Used by: inventory.py, tests/test_host_inventory.py.
"""

from pathlib import Path, PurePosixPath
from typing import Any

from hostfiles import read_json

DEFAULT_ROOT = "/var/lib/docker"
MAX_CONTAINERS = 100
ROTATING_DRIVERS = {"local", "journald", "syslog", "gelf", "fluentd", "awslogs", "none"}


def data_root(host: Path) -> Path:
    """Docker's data folder under the host root. A daemon.json value with .. in it is ignored."""
    root = str(read_json(host / "etc/docker/daemon.json").get("data-root") or DEFAULT_ROOT)
    if not root.startswith("/") or ".." in PurePosixPath(root).parts:
        root = DEFAULT_ROOT
    return host / root.lstrip("/")


def container_dirs(host: Path) -> list[Path]:
    try:
        dirs = sorted(p for p in (data_root(host) / "containers").iterdir() if p.is_dir())
    except OSError:
        return []
    return dirs[:MAX_CONTAINERS]


def names(host: Path) -> dict[str, str]:
    """Full container id -> name."""
    out: dict[str, str] = {}
    for path in container_dirs(host):
        name = str(read_json(path / "config.v2.json").get("Name") or "").lstrip("/")
        if name:
            out[path.name] = name
    return out


def _sources(config: dict[str, Any], hostconfig: dict[str, Any]) -> set[str]:
    """Host paths mounted into the container."""
    out = {str(b).split(":", 1)[0] for b in hostconfig.get("Binds") or []}
    out |= {str(m.get("Source", "")) for m in hostconfig.get("Mounts") or []}
    points = config.get("MountPoints") or {}
    out |= {str(m.get("Source", "")) for m in points.values()}
    return out - {""}


def _published(hostconfig: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for inner, binds in (hostconfig.get("PortBindings") or {}).items():
        for bind in binds or []:
            port = str(bind.get("HostPort") or "")
            if port.isdigit():
                out.append(
                    {
                        "address": str(bind.get("HostIp") or ""),
                        "port": int(port),
                        "container_port": str(inner),
                    }
                )
    return sorted(out, key=lambda p: p["port"])


def _rotates(hostconfig: dict[str, Any], daemon: dict[str, Any]) -> bool:
    log = hostconfig.get("LogConfig") or {}
    driver = str(log.get("Type") or daemon.get("log-driver") or "json-file")
    if driver in ROTATING_DRIVERS:
        return True
    return "max-size" in (log.get("Config") or {}) or "max-size" in (daemon.get("log-opts") or {})


def _is_root(user: str) -> bool:
    return user.split(":", 1)[0] in ("", "0", "root")


def _row(path: Path, daemon: dict[str, Any]) -> dict[str, Any] | None:
    config = read_json(path / "config.v2.json")
    if not config:
        return None
    hostconfig = read_json(path / "hostconfig.json")
    state = config.get("State") or {}
    inner = config.get("Config") or {}
    sources = _sources(config, hostconfig)
    memory = int(hostconfig.get("Memory") or 0)
    return {
        "id": path.name[:12],
        "name": str(config.get("Name") or path.name[:12]).lstrip("/"),
        "image": str(inner.get("Image") or ""),
        "running": bool(state.get("Running")),
        "restart_count": int(config.get("RestartCount") or 0),
        "oom_killed": bool(state.get("OOMKilled")),
        "privileged": bool(hostconfig.get("Privileged")),
        "network_host": hostconfig.get("NetworkMode") == "host",
        "pid_host": hostconfig.get("PidMode") == "host",
        "runs_as_root": _is_root(str(inner.get("User") or "")),
        "memory_limit_mb": memory // 1_048_576 if memory else None,
        "docker_socket": any(s.endswith("docker.sock") for s in sources),
        "host_root": "/" in sources,
        "log_rotation": _rotates(hostconfig, daemon),
        "cap_add": [str(c) for c in hostconfig.get("CapAdd") or []],
        "published": _published(hostconfig),
    }


def collect(host: Path) -> dict[str, Any]:
    if not (data_root(host) / "containers").is_dir():
        return {"data_found": False, "containers": []}
    daemon = read_json(host / "etc/docker/daemon.json")
    rows = [_row(path, daemon) for path in container_dirs(host)]
    return {"data_found": True, "containers": [r for r in rows if r is not None]}
