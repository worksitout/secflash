"""Answers for one package before a coding agent adds it (MCP tool check_package): the known holes
OSV lists for that version (id, severity, one-line summary, the version that fixes it), whether it
is malware (an OSV MAL- record, or a malicious entry on the install's own threat list), and the
lowest version that fixes every hole found. What leaves the server is what the threat sync and the
code scan's dependency check already send: the name and version to OSV's query endpoint, then the
advisory ids to OSV's record bucket; with no version, the newest one comes from the install's
stored answer or from a name-only request to npm or PyPI, as the newest-version check asks.
Uses: httpx, worker.jobs.threats (osv, latest, match.pick_fixed, inventory), worker.jobs.security
(retire.version_lt).
Used by: app.mcptools.write_checks (check_package), tests/test_package_check.py.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import cmp_to_key
from typing import Any, Protocol

import httpx

from worker.jobs.security.retire import version_lt
from worker.jobs.threats import latest, osv
from worker.jobs.threats.inventory import MAX_NAME, MAX_VERSION, PURL_TYPES, norm_name
from worker.jobs.threats.match import pick_fixed

# What the dependency scan knows (OSV's own ecosystem names), and the words people use for them.
ECOSYSTEMS = tuple(dict.fromkeys(PURL_TYPES.values()))
ALIASES = {
    **{e.lower(): e for e in ECOSYSTEMS},
    **{k: v for k, v in PURL_TYPES.items()},
    "golang": "Go",
    "rubygems": "RubyGems",
    "crates": "crates.io",
    "cargo": "crates.io",
    "rust": "crates.io",
    "composer": "Packagist",
    "pip": "PyPI",
    "python": "PyPI",
    "node": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "dart": "Pub",
    "elixir": "Hex",
}
MAX_ADVISORIES = 40  # records read per answer; more are counted
TIMEOUT = 8.0  # seconds per request
SOURCE = "OSV.dev"
HEADERS = {"User-Agent": "SecFlash (self-hosted)"}


class Refused(ValueError):
    """The question can't be answered as asked; the message is safe to show."""


class Osv(Protocol):
    def ids(self, ecosystem: str, name: str, version: str | None) -> set[str]: ...

    def records(self, ecosystem: str, ids: list[str]) -> Iterable[osv.Advisory]: ...


@dataclass
class OsvOnline:
    """OSV over the network, the way the threat sync reads it."""

    client: httpx.Client

    def ids(self, ecosystem: str, name: str, version: str | None) -> set[str]:
        if version:
            return osv.query(self.client, ecosystem, name, version)
        return _ids_any_version(self.client, ecosystem, name)

    def records(self, ecosystem: str, ids: list[str]) -> Iterable[osv.Advisory]:
        for _, doc in osv.fetch_records(self.client, ecosystem, ids):
            if doc is not None:
                yield osv.parse_record(doc)


def _ids_any_version(client: httpx.Client, ecosystem: str, name: str) -> set[str]:
    """The advisory ids OSV lists for any version of the package (no version is sent)."""
    asked: dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
    out: set[str] = set()
    for _ in range(osv.MAX_QUERY_PAGES):
        try:
            r = client.post(osv.QUERY_URL, json={"queries": [asked]})
        except httpx.HTTPError as exc:
            raise osv.OsvError(f"The query couldn't reach OSV: {type(exc).__name__}.") from exc
        if r.status_code != 200:
            raise osv.OsvError(f"The query answered HTTP {r.status_code}.")
        try:
            answer = (r.json().get("results") or [{}])[0]
            out.update(str(v.get("id")) for v in answer.get("vulns") or [])
            token = answer.get("next_page_token")
        except (AttributeError, IndexError, TypeError, ValueError) as exc:
            raise osv.OsvError("The query's answer couldn't be read.") from exc
        if not token:
            break
        asked["page_token"] = token
    return out


def ecosystem_of(raw: str) -> str:
    eco = ALIASES.get((raw or "").strip().lower())
    if eco is None:
        raise Refused(f"Unknown ecosystem {raw!r}. Use one of: {', '.join(ECOSYSTEMS)}.")
    return eco


def clean(name: str, version: str | None) -> tuple[str, str | None]:
    n = (name or "").strip()
    if not n or len(n) > MAX_NAME or any(ord(c) < 33 for c in n):
        raise Refused(f"Give the package name as the registry spells it (at most {MAX_NAME}).")
    v = (version or "").strip() or None
    if v is not None and (len(v) > MAX_VERSION or any(ord(c) < 33 for c in v)):
        raise Refused(f"Give one version, such as 1.2.3 (at most {MAX_VERSION} characters).")
    return n, v


def newest_online(client: httpx.Client, ecosystem: str, name: str) -> str:
    """The newest version npm or PyPI lists, asked with the name only; "" for other ecosystems,
    a name the registry doesn't know, or no answer."""
    reader = latest.READERS.get(ecosystem)
    if reader is None:
        return ""
    try:
        found = reader(client, name, ())
    except (httpx.HTTPError, latest.RateLimited):
        return ""
    return found.latest if isinstance(found, latest.Found) else ""


def _highest(versions: list[str]) -> str:
    def compare(a: str, b: str) -> int:
        return -1 if version_lt(a, b) else 1 if version_lt(b, a) else 0

    return max(versions, key=cmp_to_key(compare))


def answer(
    ecosystem: str,
    name: str,
    version: str | None,
    source: Osv,
    newest: Callable[[], str],
    listed: list[str] | None = None,
) -> dict[str, Any]:
    """The answer for one package. newest: the newest version, asked only when no version is
    given. listed: refs of malicious entries on the install's own threat list for this name."""
    asked = version
    note = ""
    if version is None:
        version = newest() or None
        note = (
            f"No version given: checked the newest, {version}."
            if version
            else "No version given and the newest isn't known here: every advisory for any "
            "version is listed, so give the version you will add."
        )
    ids = sorted(source.ids(ecosystem, name, version))
    read = list(source.records(ecosystem, ids[:MAX_ADVISORIES]))
    rows: list[dict[str, Any]] = []
    fixes: list[str] = []
    unfixed: list[str] = []
    malicious = bool(listed)
    want = norm_name(ecosystem, name)
    for adv in read:
        if adv.withdrawn:
            continue
        mine = [
            p
            for p in adv.packages
            if p.ecosystem == ecosystem and norm_name(ecosystem, p.name) == want
        ]
        fixed_list = [f for p in mine for f in p.fixed]
        fixed = (pick_fixed(version, fixed_list) if version else "") if fixed_list else ""
        if adv.kind == "malicious":
            malicious = True
        elif fixed:
            fixes.append(fixed)
        else:
            unfixed.append(adv.id)
        rows.append(
            {
                "id": adv.id,
                "cves": adv.cves,
                "severity": adv.severity,
                "summary": adv.title.splitlines()[0][:300] if adv.title else adv.id,
                "fixed_version": fixed or None,
                "fixed_in": sorted(set(fixed_list))[:10],
                "malicious": adv.kind == "malicious",
            }
        )
    rows.sort(key=lambda r: (not r["malicious"], _SEVERITY.get(r["severity"], 9), r["id"]))
    holes = [r for r in rows if not r["malicious"]]
    lowest = _highest(fixes) if version and fixes and not unfixed else None
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "version_given": asked is not None,
        "clean": not rows and not malicious,
        "malicious": malicious,
        "on_threat_list": listed or [],
        "advisories": rows,
        "advisories_total": len(ids),
        "fixed_version_exists": (not unfixed) if holes and version else None,
        "lowest_fixing_version": lowest,
        "unfixed": unfixed,
        "source": SOURCE,
        **({"note": note} if note else {}),
    }


_SEVERITY = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
