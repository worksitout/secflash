"""Cloud mode: the one switch of the hosted version (SECFLASH_CLOUD=1, docs/hosted-box.md).
This is the only place that reads it. Features ask the named questions below, never the
environment, so what the hosted version changes is listed here and nowhere else.

Uses: pydantic-settings. Used by: core.config (start-up check), app.main, app.services
(limits, suspension), app.routes (auth, servers, manage),
worker.jobs (server.hostaudit, attack_surface).
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

HOST_CHECKS_OFF = "Checks of the box SecFlash runs on are not part of the hosted version."

SETUP_CLOSED = "This SecFlash is set up by its hosting service. Use the link you were sent."
DEV_SWITCH_OFF = (
    "SECFLASH_DEV_ALLOW_LOCAL is set together with SECFLASH_CLOUD. The hosted version never "
    "starts with it. Remove it from .env."
)


class _Switch(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    secflash_cloud: bool = False


@lru_cache
def enabled() -> bool:
    """Whether this install is one customer's box of the hosted version."""
    return _Switch().secflash_cloud


def host_checks_allowed() -> bool:
    """host-audit, machine health and the local server's protections read the box SecFlash runs
    on. Hosted, that box is ours, not the customer's."""
    return not enabled()


def first_run_setup_open() -> bool:
    """Self-hosted, whoever opens a fresh install first makes the admin. Hosted, a fresh box is on
    the internet before its customer knows the address, so the management API makes the admin."""
    return not enabled()


def management_api_on() -> bool:
    """The routes the hosting service runs a box through (app.routes.manage): first admin, limits,
    suspend, health, version. Not found on a self-hosted install."""
    return enabled()


def attack_checks_by_default() -> bool:
    """What holds while no limit says whether attack-style checks may run (app.services.limits).
    Hosted they stay off until the management API turns them on."""
    return not enabled()


def internetdb_allowed() -> bool:
    """Shodan's InternetDB is free for non-commercial use only, so the hosted version never asks
    it (worker.jobs.attack_surface looks at the app's own address itself instead)."""
    return not enabled()


def check_start(dev_allow_local: bool) -> None:
    """Refuse to start hosted with the dev switch that opens the SSRF guard to local addresses."""
    if enabled() and dev_allow_local:
        raise ValueError(DEV_SWITCH_OFF)
