"""HTTP for the repo hosts besides GitHub (GitLab, Bitbucket): one client, pinned to the host's
own names, that goes through the SSRF guard on every request (core.targets: a self-hosted GitLab
address is something a person typed), follows no redirect and never reads proxy settings; a GET
with plain errors; a reader that turns a 200 answer of another shape into a plain error; and a
download that stops at a size cap. The token only travels in a header the caller sets; no error
here contains it or the address's login part.

Uses: httpx, core.targets, core.repo_hosts, worker.jobs.http_errors.
Used by: app.services (gitlab, bitbucket).
"""

from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from core.repo_hosts import RepoError
from core.targets import TargetBlocked, guarded_client
from worker.jobs.http_errors import http_error_text

TIMEOUT = 20
DOWNLOAD_TIMEOUT = 300
CHUNK = 256 * 1024


def client(
    urls: Iterable[str], headers: dict[str, str], *, timeout: float = TIMEOUT
) -> httpx.Client:
    """A guarded client that can only reach the hosts of `urls` (on their own ports)."""
    hosts, ports = set(), set()
    for url in urls:
        parts = urlsplit(url)
        hosts.add(parts.hostname or "")
        if parts.port:
            ports.add(parts.port)
    c = guarded_client(ports, timeout=timeout, follow_redirects=False, only_hosts=hosts)
    c.headers.update({"User-Agent": "SecFlash (self-hosted)", **headers})
    return c


def _refused(name: str, exc: TargetBlocked) -> RepoError:
    return RepoError(f"SecFlash doesn't reach that {name} address: {exc}.")


def check(r: httpx.Response, name: str) -> httpx.Response:
    """The answers that mean the same everywhere: a refused token, a rate limit, a redirect."""
    if r.status_code == 401:
        raise RepoError(f"{name} says the token isn't valid or has expired. Make a new one.")
    if r.status_code == 429:
        raise RepoError(f"{name} says too many requests. Try again in a few minutes.")
    if 300 <= r.status_code < 400:
        raise RepoError(f"{name} answered with a redirect, which SecFlash doesn't follow.")
    return r


def get(c: httpx.Client, url: str, name: str, **params: Any) -> httpx.Response:
    try:
        r = c.get(url, params=params or None)
    except TargetBlocked as exc:
        raise _refused(name, exc) from exc
    except httpx.HTTPError as exc:
        raise RepoError(f"Could not reach {name} ({http_error_text(exc)}).") from exc
    return check(r, name)


def read[T](r: httpx.Response, name: str, pick: Callable[[Any], T]) -> T:
    """pick(the answer's JSON). A 200 that isn't the host's (a catch-all page, JSON of another
    shape: a saved GitLab address that is not a GitLab) is a RepoError in plain words, never a
    decode or lookup error the callers don't expect."""
    try:
        return pick(r.json())
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RepoError(f"That address didn't answer like {name}.") from exc


def download(
    c: httpx.Client,
    url: str,
    dest: Path,
    max_bytes: int,
    name: str,
    what: str,
    hint: str = "",
    **params: Any,
) -> int:
    """Stream `url` into the file `dest`, stopping (and deleting it) past max_bytes. Returns the
    size. `what` names the thing in errors ("group/project"); `hint` says what a refused token
    lacks."""
    size = 0
    try:
        with c.stream("GET", url, params=params or None) as r:
            check(r, name)
            if r.status_code in (403, 404):
                raise RepoError(f"The token can't download {what} from {name}.{hint}")
            if r.status_code != 200:
                raise RepoError(f"{name} answered {r.status_code} for {what}'s archive.")
            with dest.open("wb") as f:
                for chunk in r.iter_bytes(CHUNK):
                    size += len(chunk)
                    if size > max_bytes:
                        raise RepoError(
                            f"{what} is over {max_bytes // 1_000_000} MB as an archive; code "
                            "scans skip it."
                        )
                    f.write(chunk)
    except TargetBlocked as exc:
        dest.unlink(missing_ok=True)
        raise _refused(name, exc) from exc
    except httpx.HTTPError as exc:
        dest.unlink(missing_ok=True)
        raise RepoError(f"Could not reach {name} ({http_error_text(exc)}).") from exc
    except RepoError:
        dest.unlink(missing_ok=True)
        raise
    return size
