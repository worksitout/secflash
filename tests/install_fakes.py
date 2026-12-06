"""Fake npm, PyPI and OSV answers for the safe-install tests, as respx routes: a package's version
manifest, its document with the publish times, npm's weekly downloads, PyPI's JSON, a name the
registry doesn't know, and OSV with no advisories. Dates are days before `now`.
Uses: respx, httpx, worker.jobs.installs.facts, worker.jobs.threats.osv.
Used by: tests/test_install_checks.py, tests/test_install_checks_mcp.py.
"""

import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx
import respx

from worker.jobs.installs import facts, names
from worker.jobs.threats import osv


def iso(now: datetime, days: float) -> str:
    return (now - timedelta(days=days)).isoformat().replace("+00:00", "Z")


def npm_package(
    router: respx.Router,
    name: str,
    *,
    now: datetime | None = None,
    versions: dict[str, float] | None = None,
    weekly: int | None = 5_000_000,
    scripts: dict[str, str] | None = None,
    description: str = "A package.",
) -> None:
    """versions: version to days since it was published; the last one is the newest."""
    when = now or datetime.now(UTC)
    listed = versions or {"1.0.0": 900, "1.2.0": 400}
    path = quote(name, safe="@")
    newest = list(listed)[-1]
    times = {"created": iso(when, max(listed.values())), "modified": iso(when, 1)}
    times |= {v: iso(when, d) for v, d in listed.items()}
    manifests = {
        v: {"name": name, "version": v, "description": description, "scripts": scripts or {}}
        for v in listed
    }
    for v, manifest in manifests.items():
        router.get(f"{facts.NPM_REGISTRY}/{path}/{v}").mock(httpx.Response(200, json=manifest))
    router.get(f"{facts.NPM_REGISTRY}/{path}/latest").mock(
        httpx.Response(200, json=manifests[newest])
    )
    router.get(
        url__regex=rf"^{re.escape(facts.NPM_REGISTRY)}/{re.escape(path)}/(?!latest$)[^/]+$"
    ).mock(httpx.Response(404, json={"error": "version not found"}))
    doc: dict[str, Any] = {
        "name": name,
        "dist-tags": {"latest": newest},
        "versions": manifests,
        "time": times,
    }
    router.get(f"{facts.NPM_REGISTRY}/{path}").mock(httpx.Response(200, json=doc))
    downloads = facts.NPM_DOWNLOADS.format(name=quote(name, safe="@/"))
    if weekly is None:
        router.get(downloads).mock(httpx.Response(404, json={"error": "not found"}))
    else:
        router.get(downloads).mock(httpx.Response(200, json={"downloads": weekly, "package": name}))


def npm_missing(router: respx.Router, name: str) -> None:
    path = quote(name, safe="@")
    router.get(url__regex=rf"^{re.escape(facts.NPM_REGISTRY)}/{re.escape(path)}(/.*)?$").mock(
        httpx.Response(404, json={"error": "Not found"})
    )
    router.get(facts.NPM_DOWNLOADS.format(name=quote(name, safe="@/"))).mock(
        httpx.Response(404, json={"error": "not found"})
    )


def pypi_package(
    router: respx.Router,
    name: str,
    *,
    now: datetime | None = None,
    releases: dict[str, float] | None = None,
) -> None:
    when = now or datetime.now(UTC)
    listed = releases or {"1.0": 900, "2.0": 300}
    doc = {
        "info": {"name": name, "version": list(listed)[-1]},
        "releases": {
            v: [{"filename": f"{name}-{v}.tar.gz", "upload_time_iso_8601": iso(when, d)}]
            for v, d in listed.items()
        },
    }
    router.get(facts.PYPI_URL.format(name=names.key("PyPI", name))).mock(
        httpx.Response(200, json=doc)
    )


def pypi_missing(router: respx.Router, name: str) -> None:
    router.get(facts.PYPI_URL.format(name=names.key("PyPI", name))).mock(
        httpx.Response(404, json={"message": "Not Found"})
    )


def osv_clean(router: respx.Router) -> None:
    router.post(osv.QUERY_URL).mock(httpx.Response(200, json={"results": [{}]}))
