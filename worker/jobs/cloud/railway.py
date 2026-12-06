"""Railway: the projects the token can see, their services' public domains, and each service
whose database port is reachable from the internet through a TCP proxy. Railway's API is GraphQL
only, so every request is a POST, but each one carries a fixed read query from this file, never a
mutation, and variables hold nothing but ids Railway gave us. Railway has no read-only tokens.
Service variables are never asked for.

Uses: httpx, worker.jobs.cloud (base, found). Used by: worker.jobs.cloud.
"""

import re
from functools import partial
from typing import Any

import httpx

from core.findings import FindingIn, Severity
from worker.jobs.cloud import found
from worker.jobs.cloud.base import CloudError, Refused, Skipped, api_client, finding, unique

BASE = "https://backboard.railway.com/graphql/"
PATH = "v2"
MAX_PAGES = 5
MAX_PROJECTS = 50
BATCH = 20  # services asked about in one request: the free plan allows 100 requests an hour
DATABASE_PORTS = {5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 27017: "MongoDB"}
NOT_ALLOWED = re.compile(r"not authori[sz]ed|unauthori[sz]ed|forbidden|invalid.{0,20}token", re.I)

PROJECTS = (
    "query($after: String) { projects(first: 50, after: $after) { "
    "pageInfo { hasNextPage endCursor } edges { node { id name } } } }"
)
PROJECT = (
    "query($id: String!) { project(id: $id) { "
    "environments(first: 20, isEphemeral: false) { edges { node { id name "
    "serviceInstances(first: 100) { edges { node { serviceId serviceName "
    "domains { serviceDomains { domain } customDomains { domain } } } } } } } } } }"
)
PROXY = "tcpProxies(environmentId: $e{n}, serviceId: $s{n}) { domain proxyPort applicationPort }"

Service = dict[str, Any]


def _query(client: httpx.Client, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """The data of one read query. Railway answers a bad token with HTTP 200 and an error."""
    try:
        r = client.post(PATH, json={"query": query, "variables": variables})
    except httpx.HTTPError as exc:
        raise CloudError(f"Couldn't reach the service: {type(exc).__name__}") from exc
    refused = Refused(
        "The service refused the token. Check that it's still valid and is an account or "
        "workspace token, not a project token."
    )
    if r.status_code in (401, 403):
        raise refused
    if r.status_code == 429:
        raise CloudError("The service says too many requests. The next check tries again.")
    if r.status_code >= 400:
        raise CloudError(f"The service answered HTTP {r.status_code}.")
    try:
        body = r.json()
    except ValueError as exc:
        raise CloudError("The service's answer couldn't be read.") from exc
    errors = body.get("errors") if isinstance(body, dict) else None
    if errors:
        if any(NOT_ALLOWED.search(str(e.get("message", ""))) for e in errors):
            raise refused
        raise CloudError("The service answered with an error.")
    data = body.get("data") if isinstance(body, dict) else None
    if not isinstance(data, dict):
        raise CloudError("The service's answer couldn't be read.")
    return data


def _nodes(connection: Any) -> list[dict[str, Any]]:
    return [e["node"] for e in (connection or {}).get("edges") or [] if e.get("node")]


def _projects(client: httpx.Client) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    after = None
    for _ in range(MAX_PAGES):
        page = _query(client, PROJECTS, {"after": after}).get("projects") or {}
        out += _nodes(page)
        info = page.get("pageInfo") or {}
        after = info.get("endCursor")
        if not info.get("hasNextPage") or not after:
            break
    return out[:MAX_PROJECTS]


def _services(client: httpx.Client, project: dict[str, Any]) -> list[Service]:
    """Each service of the project's lasting environments, with its public domains."""
    data = _query(client, PROJECT, {"id": project["id"]}).get("project") or {}
    out: list[Service] = []
    for environment in _nodes(data.get("environments")):
        for instance in _nodes(environment.get("serviceInstances")):
            domains = instance.get("domains") or {}
            out.append(
                {
                    "project": str(project.get("name")),
                    "environment": str(environment.get("name")),
                    "environment_id": str(environment.get("id")),
                    "id": str(instance.get("serviceId")),
                    "name": str(instance.get("serviceName")),
                    "own": [d.get("domain") for d in domains.get("customDomains") or []],
                    "railway": [d.get("domain") for d in domains.get("serviceDomains") or []],
                }
            )
    return out


def _proxies(client: httpx.Client, services: list[Service]) -> list[list[dict[str, Any]]]:
    """Each service's TCP proxies, in the services' order, a batch of them per request."""
    out: list[list[dict[str, Any]]] = []
    for start in range(0, len(services), BATCH):
        batch = services[start : start + BATCH]
        names = ", ".join(f"$e{n}: String!, $s{n}: String!" for n in range(len(batch)))
        fields = " ".join(f"p{n}: {PROXY.replace('{n}', str(n))}" for n in range(len(batch)))
        variables: dict[str, Any] = {}
        for n, service in enumerate(batch):
            variables |= {f"e{n}": service["environment_id"], f"s{n}": service["id"]}
        data = _query(client, f"query({names}) {{ {fields} }}", variables)
        out += [data.get(f"p{n}") or [] for n in range(len(batch))]
    return out


def _public_databases(service: Service, proxies: list[dict[str, Any]]) -> list[FindingIn]:
    out: list[FindingIn] = []
    for proxy in proxies:
        kind = DATABASE_PORTS.get(int(proxy.get("applicationPort") or 0))
        if not kind:
            continue
        name = service["name"]
        out.append(
            finding(
                f"cloud.railway.public_database.{service['id']}",
                Severity.medium,
                f"{name}: the {kind} port is reachable from the internet",
                f"railway:{service['project']}/{name}",
                "A TCP proxy publishes the database's port, so only the password stands "
                "between it and the internet.",
                "In Railway, open the service's Settings, Networking, and remove the TCP proxy. "
                "Services in the same project reach it over private networking.",
                {
                    "address": f"{proxy.get('domain')}:{proxy.get('proxyPort')}",
                    "port": proxy.get("applicationPort"),
                    "environment": service["environment"],
                },
            )
        )
    return out


def _addresses(service: Service) -> list[found.Entry | None]:
    """The service's own domains, or its first Railway address when it has none."""
    return [found.app(service["name"], d) for d in service["own"] or service["railway"][:1]]


def check(token: str) -> tuple[list[FindingIn], dict[str, Any]]:
    skipped = Skipped()
    findings: list[FindingIn] = []
    with api_client(BASE, token) as client:
        projects = _projects(client)
        services = [s for p in projects for s in _services(client, p)]
        proxies = skipped.try_read(
            "Database exposure",
            "a token that can read the services' networking",
            ("cloud.railway.public_database.",),
            partial(_proxies, client, services),
        )
    for service, listed in zip(services, proxies or [], strict=False):
        findings += _public_databases(service, listed)
    data = {
        "projects": [str(p.get("name")) for p in projects],
        "services": [
            {"project": s["project"], "environment": s["environment"], "name": s["name"]}
            for s in services
        ],
        "skipped": skipped.as_data(),
        "found": found.listed(entry for s in services for entry in _addresses(s)),
    }
    return unique(findings), data
