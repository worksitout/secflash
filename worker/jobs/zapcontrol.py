"""Client for the zap-control service. zap-control is the only thing that holds the Docker socket;
it runs the ZAP container (image fixed, name "secflash-zap") for one plan and removes it, and stops
it when the scan is cancelled. The worker calls it with a token so the worker never touches the
socket.

Uses: httpx, core.config. Used by: worker.jobs.zap, worker.cancel.
"""

import httpx

from core.config import get_settings


class ZapControlError(RuntimeError):
    pass


def run_zap_plan(plan_path: str, timeout: int) -> dict[str, object]:
    """Run a ZAP Automation Framework plan (path inside the shared /zap/wrk volume). Blocks until
    ZAP finishes or the timeout, then the container is removed. Returns {exit, log, oom_killed,
    mem_limit_mb}: oom_killed is Docker's word that ZAP hit the container's memory cap."""
    settings = get_settings()
    if not settings.zap_control_url:
        raise ZapControlError("ZAP is not configured on this server (ZAP_CONTROL_URL unset)")
    try:
        with httpx.Client(timeout=timeout + 30) as client:
            r = client.post(
                settings.zap_control_url.rstrip("/") + "/run",
                headers={"Authorization": f"Bearer {settings.zap_control_token}"},
                json={"plan": plan_path, "timeout": timeout},
            )
    except httpx.HTTPError as exc:
        raise ZapControlError(f"could not reach zap-control: {type(exc).__name__}") from exc
    if r.status_code != 200:
        raise ZapControlError(f"zap-control answered {r.status_code}: {r.text[:200]}")
    return dict(r.json())


def stop_zap() -> bool:
    """Ask zap-control to stop the running ZAP container (a cancelled scan). zap-control only ever
    stops its own fixed container. True when one was running."""
    settings = get_settings()
    if not settings.zap_control_url:
        return False
    try:
        r = httpx.post(
            settings.zap_control_url.rstrip("/") + "/stop",
            headers={"Authorization": f"Bearer {settings.zap_control_token}"},
            timeout=30,
        )
    except httpx.HTTPError as exc:
        raise ZapControlError(f"could not reach zap-control: {type(exc).__name__}") from exc
    if r.status_code != 200:
        raise ZapControlError(f"zap-control answered {r.status_code}: {r.text[:200]}")
    return bool(r.json().get("stopped"))
