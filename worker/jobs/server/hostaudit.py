"""Client for the host-audit service, which runs Lynis and AIDE against the server SecFlash runs
on (host root mounted read-only, no Docker socket). The worker calls it with a token and gets the
raw reports back; worker.jobs.server.inside turns them into findings. run_posture asks for the
read-only posture facts the Server page's Verify buttons use (worker.jobs.server.posture).

run_health, run_inventory, run_packages, run_watch and run_updates ask for its file-read parts by
name.
run_events asks for what happened since the last look and hands back what that look remembered.
list_files and pack_files are the malware watch's two calls: the files in the watched folders,
and a batch of them as a tar stream (worker.jobs.malware).

Uses: httpx, core.config, core.cloud_mode. Used by: worker.jobs.server (audit, verify, health,
watch), worker.jobs.detect.run, worker.jobs.malware.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx

from core import cloud_mode
from core.config import get_settings

TIMEOUT = 1260  # host-audit gives each of its two tools up to 600 s
POSTURE_TIMEOUT = 60


class HostAuditError(RuntimeError):
    pass


def configured() -> bool:
    """Never in the hosted version: the box is ours, not the customer's (core.cloud_mode)."""
    s = get_settings()
    return cloud_mode.host_checks_allowed() and bool(s.host_audit_url and s.host_audit_token)


def run_host_audit(
    tools: tuple[str, ...] = ("lynis", "aide"),
    timeout: float = TIMEOUT,
    memory: dict[str, Any] | None = None,
) -> dict[str, dict[str, object]]:
    """Returns {"lynis": {exit, report, log}, "aide": {exit, baseline, log}}; a tool that broke
    has {exit: -1, error}. `memory` goes to the tools that read on from their last call."""
    if not cloud_mode.host_checks_allowed():
        raise HostAuditError(cloud_mode.HOST_CHECKS_OFF)
    s = get_settings()
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.post(
                s.host_audit_url.rstrip("/") + "/run",
                headers={"Authorization": f"Bearer {s.host_audit_token}"},
                json={"tools": list(tools), **({"memory": memory} if memory else {})},
            )
    except httpx.HTTPError as exc:
        raise HostAuditError(f"could not reach host-audit: {type(exc).__name__}") from exc
    if r.status_code != 200:
        raise HostAuditError(f"host-audit answered {r.status_code}: {r.text[:200]}")
    return dict(r.json())


def _part(tool: str, memory: dict[str, Any] | None = None) -> dict[str, Any]:
    """One file-read part of host-audit. Raises HostAuditError when it can't be had."""
    part = run_host_audit((tool,), timeout=POSTURE_TIMEOUT, memory=memory).get(tool)
    if part is None:
        raise HostAuditError(f"host-audit doesn't know the {tool} check yet: run ./update.sh")
    if not isinstance(part, dict) or ("exit" in part and "error" in part):
        raise HostAuditError(f"host-audit {tool} failed: {str(part)[:200]}")
    return part


def run_health() -> dict[str, Any]:
    return _part("health")


def run_inventory() -> dict[str, Any]:
    return _part("inventory")


def run_packages() -> dict[str, Any]:
    return _part("packages")


def run_watch() -> dict[str, Any]:
    return _part("watch")


def run_updates() -> dict[str, Any]:
    """What the updates and backup watch reads (worker.jobs.server.watch)."""
    return _part("updates")


def run_events(memory: dict[str, Any]) -> dict[str, Any]:
    """New logins, CPU, bytes sent and open connections since the look that left `memory`."""
    return _part("events", memory)


def run_posture() -> dict[str, object]:
    """host-audit's posture facts (file reads only, a second or two)."""
    raw = run_host_audit(("posture",), timeout=POSTURE_TIMEOUT)
    posture = raw.get("posture")
    if posture is None:
        raise HostAuditError("host-audit doesn't know the posture check yet: run ./update.sh")
    if not isinstance(posture, dict) or ("exit" in posture and "error" in posture):
        raise HostAuditError(f"host-audit posture failed: {str(posture)[:200]}")
    return posture


LIST_TIMEOUT = 300  # host-audit gives each folder up to 120 s
PACK_TIMEOUT = httpx.Timeout(60, read=120)  # between two blocks of the stream


def _post_files(path: str, body: dict[str, Any], timeout: Any) -> httpx.Response:
    if not cloud_mode.host_checks_allowed():
        raise HostAuditError(cloud_mode.HOST_CHECKS_OFF)
    s = get_settings()
    try:
        with httpx.Client(timeout=timeout) as client:
            r = client.post(
                s.host_audit_url.rstrip("/") + path,
                headers={"Authorization": f"Bearer {s.host_audit_token}"},
                json=body,
            )
    except httpx.HTTPError as exc:
        raise HostAuditError(f"could not reach host-audit: {type(exc).__name__}") from exc
    if r.status_code == 404:
        raise HostAuditError("host-audit doesn't know the malware watch yet: run ./update.sh")
    if r.status_code != 200:
        raise HostAuditError(f"host-audit answered {r.status_code}: {r.text[:200]}")
    return r


def list_files(
    folders: list[str],
    *,
    max_files: int,
    max_size: int,
    since_ns: int | None = None,
    entries: bool = False,
) -> dict[str, Any]:
    """{"now_ns": host clock, "folders": {folder: {ok, error?, files, changed, bytes, skipped,
    truncated, entries?}}}. entries: each file as [path, size, mtime_ns, ctime_ns]."""
    body: dict[str, Any] = {
        "folders": folders,
        "max_files": max_files,
        "max_size": max_size,
        "entries": entries,
    }
    if since_ns is not None:
        body["since_ns"] = since_ns
    return dict(_post_files("/files/list", body, LIST_TIMEOUT).json())


@contextmanager
def pack_files(folder: str, paths: list[str], max_size: int) -> Iterator[Iterator[bytes]]:
    """The asked files of one folder as a tar stream, in raw blocks (worker.jobs.malware.batch
    reads it). Member "<n>" is the n-th path; the last member, index.json, says why a missing
    one wasn't sent."""
    if not cloud_mode.host_checks_allowed():
        raise HostAuditError(cloud_mode.HOST_CHECKS_OFF)
    s = get_settings()
    body = {"folder": folder, "paths": paths, "max_size": max_size}
    try:
        with (
            httpx.Client(timeout=PACK_TIMEOUT) as client,
            client.stream(
                "POST",
                s.host_audit_url.rstrip("/") + "/files/pack",
                headers={"Authorization": f"Bearer {s.host_audit_token}"},
                json=body,
            ) as r,
        ):
            if r.status_code != 200:
                r.read()
                if r.status_code == 404:
                    raise HostAuditError(
                        "host-audit doesn't know the malware watch yet: run ./update.sh"
                    )
                raise HostAuditError(f"host-audit answered {r.status_code}: {r.text[:200]}")
            yield r.iter_raw(256 * 1024)
    except httpx.HTTPError as exc:
        raise HostAuditError(f"could not reach host-audit: {type(exc).__name__}") from exc
