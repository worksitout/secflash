"""Which kind a hosting finding is, so the Cloud page can list one row per kind instead of one per
function, domain or repo. with_kind() adds to a stored result, on the way out: its SF code, `kind`
(the key findings of one kind share within an account), `kind_name` (the kind in a few words,
without the item's name), `kind_unit` (what one of them is, in the plural: "functions") and
`kind_where` (the Supabase project they sit in, so two projects stay two rows). The kind is the
finding's code; an advisor we have no code for goes by its name in the check id
(cloud.supabase.<name>.<key>) and Supabase's own title. Nothing is stored, so older results get
the same fields. A result no code knows gets no kind and stays a row of its own.

kind_rows() is the page's own grouping (web/src/pages/cloud/findingKinds.ts, kindRows): the rows a
card lists, so the Cloud heading counts what the cards show. Both read one fixture in their tests
(web/src/pages/cloud/kindRows.fixture.json).

Uses: core.codes. Used by: app.routes.cloud, app.services.cloud_overview.
"""

from typing import Any

from core.codes import resolve

Result = dict[str, Any]

# What one finding of a code is about, only where the check makes one finding per such thing.
_UNITS: dict[str, tuple[str, ...]] = {
    "servers": ("SF-CLD-101", "SF-CLD-104", "SF-CLD-106"),
    "ports": ("SF-CLD-102", "SF-CLD-203"),
    "firewalls": ("SF-CLD-103", "SF-CLD-202", "SF-CLD-204"),
    "volumes": ("SF-CLD-105", "SF-CLD-213"),
    "load balancers": ("SF-CLD-107", "SF-CLD-208"),
    "resources": ("SF-CLD-108",),
    "addresses": ("SF-CLD-109", "SF-CLD-212", "SF-CLD-701"),
    "Droplets": ("SF-CLD-201", "SF-CLD-205", "SF-CLD-206"),
    "databases": ("SF-CLD-207", "SF-CLD-061", "SF-CLD-066"),
    "clusters": ("SF-CLD-209", "SF-CLD-210"),
    "Spaces": ("SF-CLD-211",),
    "domains": (
        "SF-CLD-301",
        "SF-CLD-302",
        "SF-CLD-303",
        "SF-CLD-305",
        "SF-CLD-307",
        "SF-CLD-308",
        "SF-CLD-309",
        "SF-CLD-310",
        "SF-CLD-311",
        "SF-CLD-405",
        "SF-CLD-406",
    ),
    "DNS records": ("SF-CLD-304", "SF-CLD-306"),
    "buckets": ("SF-CLD-312", "SF-CLD-515", "SF-CLD-526"),
    "accounts": ("SF-CLD-313", "SF-CLD-314"),
    "projects": (
        "SF-CLD-401",
        "SF-CLD-402",
        "SF-CLD-403",
        "SF-CLD-407",
        "SF-CLD-071",
        "SF-CLD-072",
        "SF-CLD-073",
        "SF-CLD-074",
    ),
    "tokens": ("SF-CLD-404",),
    "teams": ("SF-CLD-408",),
    "tables": ("SF-CLD-501", "SF-CLD-502", "SF-CLD-503", "SF-CLD-514"),
    "views": ("SF-CLD-505", "SF-CLD-506", "SF-CLD-513"),
    "policies": ("SF-CLD-507", "SF-CLD-508"),
    "functions": ("SF-CLD-509", "SF-CLD-510", "SF-CLD-511"),
    "queues": ("SF-CLD-512",),
    "extensions": ("SF-CLD-518", "SF-CLD-519"),
    "foreign keys": ("SF-CLD-521",),
    "repos": (
        "SF-CLD-601",
        "SF-CLD-602",
        "SF-CLD-603",
        "SF-CLD-604",
        "SF-CLD-605",
        "SF-CLD-606",
    ),
    "sites": ("SF-CLD-011",),
    "Postgres databases": ("SF-CLD-021",),
    "Key Value instances": ("SF-CLD-022",),
    "apps": ("SF-CLD-031", "SF-CLD-062", "SF-CLD-063", "SF-CLD-064"),
    "services": ("SF-CLD-041",),
    "sets of rules": ("SF-CLD-051", "SF-CLD-052"),
    "organizations": ("SF-CLD-075",),
    "webhook endpoints": ("SF-CLD-081", "SF-CLD-082", "SF-CLD-083"),
    "devices": ("SF-CLD-091", "SF-CLD-092", "SF-CLD-093"),
    "auth keys": ("SF-CLD-095",),
}
UNITS: dict[str, str] = {code: unit for unit, codes in _UNITS.items() for code in codes}

SUPABASE = "cloud.supabase."
PROJECT = "supabase:"


def _project(check_id: str, location: str) -> str:
    """The Supabase project a finding sits in, as its location says it; "" anywhere else."""
    return location if check_id.startswith(SUPABASE) and location.startswith(PROJECT) else ""


def _unlisted(check_id: str, title: str, where: str) -> tuple[str, str]:
    """(kind, name) for a finding only a catch-all code covers. A Supabase advisor is named in
    its check id and titled "<project>: <Supabase's title>"; anything else has no kind."""
    parts = check_id.split(".")
    if not where or len(parts) < 4:
        return "", ""
    lead = f"{where.removeprefix(PROJECT)}: "
    return ".".join(parts[:3]), title.removeprefix(lead)


def kind_rows(findings: list[Result]) -> list[list[Result]]:
    """An account's findings (with_kind's output) as the rows its card lists: findings of one
    kind are one row; a finding with no kind, or a kind with no name, is a row of its own."""
    groups: dict[str, list[Result]] = {}
    for n, found in enumerate(findings):
        key = str(found["kind"]) if found.get("kind") and found.get("kind_name") else f"#{n}"
        groups.setdefault(key, []).append(found)
    return list(groups.values())


def with_kind(result: Result) -> Result:
    """A stored hosting result with its code and, when it has one, its kind."""
    check_id = str(result.get("check_id", ""))
    code = resolve(check_id, str(result.get("category", "")))
    out = {**result, "code": code.code}
    where = _project(check_id, str(result.get("location", "")))
    if code.catch_all:
        kind, name = _unlisted(check_id, str(result.get("title", "")), where)
    else:
        kind, name = code.code, code.name
    if not kind or not name:
        return out
    return {
        **out,
        "kind": f"{kind}|{where}" if where else kind,
        "kind_name": name,
        "kind_unit": UNITS.get(code.code, ""),
        "kind_where": where,
    }
