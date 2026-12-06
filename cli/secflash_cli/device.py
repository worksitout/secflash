"""Sign in with the browser, for `secflash login`: asks SecFlash for a code (POST
/api/device/start), prints it with the link, opens the browser there, then polls
/api/device/poll at the interval SecFlash gives (slowing down when told to) until the person
allows or denies it in the dashboard or the code expires. Returns the token, which the caller
saves; it is never printed.
Uses: httpx, webbrowser (passed in, so tests fake both). Used by: secflash_cli.creds,
tests/test_cli_device_login.py.
"""

import time
from collections.abc import Callable
from typing import Any, TextIO
from urllib.parse import urlsplit

import httpx

HEADERS = {"X-SecFlash": "1", "Accept": "application/json"}
MAX_NETWORK_MISSES = 5  # polls in a row that may fail on the network before giving up


class DeviceError(Exception):
    """The sign-in didn't give a token; the message says why, in plain words."""


def _json(r: httpx.Response) -> dict[str, Any]:
    try:
        doc = r.json()
    except ValueError:
        return {}
    return doc if isinstance(doc, dict) else {}


def _start(http: httpx.Client, url: str, client: str, name: str) -> dict[str, Any]:
    try:
        r = http.post(
            f"{url}/api/device/start", json={"client": client, "name": name}, headers=HEADERS
        )
    except httpx.HTTPError as exc:
        raise DeviceError(f"Couldn't reach SecFlash at {url}: {type(exc).__name__}.") from exc
    if r.status_code in (404, 405):
        raise DeviceError(
            "This SecFlash doesn't offer sign-in with the browser yet. "
            "Run secflash login --token and paste a token from MCP > Tokens."
        )
    doc = _json(r)
    if r.status_code != 200 or not doc.get("device_code") or not doc.get("user_code"):
        why = doc.get("detail") or f"it answered {r.status_code}"
        raise DeviceError(f"SecFlash couldn't start the sign-in: {why}")
    return doc


def link_for(url: str, verify_url: object, user_code: str) -> str:
    """The page to open: SecFlash's own link when it is a web address, else built from url."""
    if isinstance(verify_url, str):
        parts = urlsplit(verify_url)
        if parts.scheme in ("http", "https") and parts.netloc:
            return verify_url
    return f"{url}/device?code={user_code}"


def sign_in(
    url: str,
    *,
    http: httpx.Client,
    name: str,
    out: TextIO,
    open_browser: Callable[[str], object],
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    client: str = "cli",
) -> str:
    """The token once the person allows the sign-in, or DeviceError."""
    started = _start(http, url, client, name)
    code = str(started["user_code"])
    link = link_for(url, started.get("verify_url"), code)
    interval = max(1, int(started.get("interval") or 5))
    deadline = clock() + max(1, int(started.get("expires_in") or 600))
    print(f"Your code: {code}", file=out)
    print(f"Open {link} and check the code matches, then allow it.", file=out)
    try:
        opened = bool(open_browser(link))
    except Exception:  # no browser here (a server, a container): the link is printed above
        opened = False
    print(
        "Waiting for you in the browser..." if opened else "Open the link in a browser.",
        file=out,
        flush=True,
    )
    misses = 0
    while clock() < deadline:
        sleep(interval)
        try:
            r = http.post(
                f"{url}/api/device/poll",
                json={"device_code": started["device_code"]},
                headers=HEADERS,
            )
        except httpx.HTTPError as exc:
            misses += 1
            if misses >= MAX_NETWORK_MISSES:
                raise DeviceError(f"Lost SecFlash at {url}: {type(exc).__name__}.") from exc
            continue
        misses = 0
        doc = _json(r)
        if r.status_code == 200 and str(doc.get("token") or "").startswith("sfm_"):
            return str(doc["token"])
        error = doc.get("error")
        if error == "authorization_pending":
            continue
        if error == "slow_down":
            interval = max(interval + 5, int(doc.get("interval") or 0))
            continue
        if error == "access_denied":
            raise DeviceError("The sign-in was denied in the browser. Nothing was saved.")
        if error == "expired_token":
            raise DeviceError("The code expired before it was allowed. Run secflash login again.")
        if r.status_code >= 500:
            misses += 1
            if misses >= MAX_NETWORK_MISSES:
                raise DeviceError(f"SecFlash answered {r.status_code} while waiting.")
            continue
        raise DeviceError(f"SecFlash gave an answer this command doesn't know ({r.status_code}).")
    raise DeviceError("The code expired before it was allowed. Run secflash login again.")
