"""Shared parts of the hosting integrations: a client fixed to one vendor API host with no
redirects, one error type with a plain message, the finding shape, the ports a set of firewall
rules lets in, and Skipped, which lets one part of a check say "needs more permission" or
"couldn't be read" while the rest runs. These are vendor APIs, not scan targets, so the SSRF guard
doesn't apply; the host is a constant here, never user input.

Uses: httpx, core.findings.
Used by: worker.jobs.cloud (hetzner, cloudflare, supabase, vercel, digitalocean, github, netlify,
render, fly, railway, firebase, coolify, coolify_http, neon, stripe, tailscale,
backups, run).
"""

from collections.abc import Callable, Iterable
from typing import Any

import httpx

from core.findings import Category, FindingIn, Severity

TIMEOUT = 20
MAX_RANGE = 2000  # a wider rule counts as "everything", not a list of ports


class CloudError(RuntimeError):
    """A check that couldn't finish, in words the dashboard can show. Never holds the token."""


class Refused(CloudError):
    """The service turned the token away (HTTP 401 or 403)."""


class Missing(CloudError):
    """The service has nothing at that path (HTTP 404)."""


def api_client(base_url: str, token: str) -> httpx.Client:
    return httpx.Client(
        base_url=base_url,
        headers={"Authorization": f"Bearer {token}"},
        timeout=TIMEOUT,
        follow_redirects=False,
        trust_env=False,
    )


def get_json(client: httpx.Client, path: str, params: dict[str, Any] | None = None) -> Any:
    try:
        r = client.get(path, params=params)
    except httpx.HTTPError as exc:
        raise CloudError(f"Couldn't reach the service: {type(exc).__name__}") from exc
    if r.status_code in (401, 403):
        raise Refused(
            f"The service refused the token (HTTP {r.status_code}). Check that it's still valid "
            "and has the permissions listed on its card."
        )
    if r.status_code == 429:
        raise CloudError("The service says too many requests. The next check tries again.")
    if r.status_code >= 400:
        error = Missing if r.status_code == 404 else CloudError
        raise error(f"The service answered HTTP {r.status_code} for {path.split('?')[0]}.")
    try:
        return r.json()
    except ValueError as exc:
        raise CloudError("The service's answer couldn't be read.") from exc


class Skipped:
    """The parts of a check that couldn't be read. A part is read only after the provider's main
    call worked, so a refusal here means a missing permission, not a bad token: the part is listed
    with the permission it needs. A part with no permission named couldn't be read for another
    reason (one item's page was gone). Each part carries the check ids it would have set (exact,
    or a prefix ending in "."), so run.py keeps those findings as they were."""

    def __init__(self) -> None:
        self._parts: dict[str, dict[str, Any]] = {}

    def read[T](
        self, check: str, needs: str, ids: Iterable[str], fetch: Callable[[], T]
    ) -> T | None:
        """What fetch() returns, or None when the token may not read it. Any other failure is
        the whole check's."""
        try:
            return fetch()
        except Refused:
            self._skip(check, needs, ids)
            return None

    def read_item[T](
        self, check: str, needs: str, ids: Iterable[str], fetch: Callable[[], T]
    ) -> T | None:
        """Like read(), for the detail of one item of a list (an app's hostnames, a service's
        own domains): the item can be gone, or have no such page, by the time it is asked for
        (HTTP 404). The part is then listed as not read, with no permission named, and the rest
        of the check goes on. Any other failure (the service down, too many requests) is still
        the whole check's, and so is a 404 on the provider's main list, which is never read
        through here."""
        try:
            return self.read(check, needs, ids, fetch)
        except Missing:
            self._skip(check, "", ids)
            return None

    def try_read[T](
        self, check: str, needs: str, ids: Iterable[str], fetch: Callable[[], T]
    ) -> T | None:
        """Like read(), for a part added to a check people already rely on: whatever goes wrong
        with it (an odd answer, a timeout) lists the part with no permission named and never
        fails the rest."""
        try:
            return self.read(check, needs, ids, fetch)
        except CloudError:
            self._skip(check, "", ids)
            return None

    def _skip(self, check: str, needs: str, ids: Iterable[str]) -> None:
        part = self._parts.setdefault(check, {"check": check, "needs": needs, "ids": []})
        part["needs"] = part["needs"] or needs  # refused for one item, gone for another
        part["ids"] += [i for i in ids if i not in part["ids"]]

    def as_data(self) -> list[dict[str, Any]]:
        return list(self._parts.values())


def or_none[T](fetch: Callable[[], T]) -> T | None:
    """What fetch() returns, or None when the service has nothing at that path (HTTP 404): an
    account that doesn't use that product. Not an error, and not a finding."""
    try:
        return fetch()
    except Missing:
        return None


def allowed_ports(spans: Iterable[tuple[int, int]]) -> tuple[list[int], bool]:
    """What a machine's firewalls let in from anywhere, for the Server page's ports table: the
    ports of its open (first, last) rules, and whether one of them is too wide to list."""
    ports: set[int] = set()
    wide = False
    for first, last in spans:
        if last - first > MAX_RANGE:
            wide = True
        else:
            ports |= set(range(first, last + 1))
    return sorted(ports), wide


def unique(findings: list[FindingIn]) -> list[FindingIn]:
    """One finding per check_id: two rules on one port are one problem."""
    return list({f.check_id: f for f in findings}.values())


def finding(
    check_id: str,
    severity: Severity,
    title: str,
    location: str,
    summary: str,
    fix: str,
    evidence: dict[str, Any] | None = None,
) -> FindingIn:
    return FindingIn(
        check_id=check_id,
        category=Category.security,
        severity=severity,
        title=title,
        location=location,
        summary=summary,
        evidence=evidence or {},
        fix=fix,
    )
