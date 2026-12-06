"""Fakes for the threat tests: rows (an app, a threat) and a fake OSV bucket and query API on respx,
with the shapes the real feeds gave on 2026-11-06.
Uses: respx, httpx, app.models. Used by: the threat tests.
"""

import gzip
import json
from typing import Any

import httpx
import respx
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, AppSbom, Project, Threat, ThreatFeed
from worker.jobs.threats import osv


def add_app(
    db: Session,
    name: str = "shop",
    *,
    parent_id: int | None = None,
    repo: str | None = None,
    linked: bool = False,
) -> App:
    project = db.query(Project).first()
    if project is None:
        project = Project(name="Default")
        db.add(project)
        db.flush()
    app = App(
        name=name,
        project_id=project.id,
        url=f"https://{name}.example",
        host=f"{name}.example",
        status="active",
        parent_id=parent_id,
        repo="acme/shop" if linked else repo,
    )
    db.add(app)
    db.flush()
    if linked:  # a repo with a stored SBOM: what a code scan leaves behind
        db.add(AppSbom(app_id=app.id, repo="acme/shop", data=gzip.compress(b"{}")))
    db.commit()
    return app


def add_threat(db: Session, ref: str = "GHSA-aaaa-bbbb-cccc", **over: Any) -> Threat:
    fields: dict[str, Any] = {
        "ref": ref,
        "aliases": [],
        "cves": [],
        "kind": "package",
        "title": "A hole in lodash",
        "severity": "medium",
        "packages": [{"ecosystem": "npm", "name": "lodash"}],
        "first_seen_at": utcnow(),
    }
    threat = Threat(**{**fields, **over})
    db.add(threat)
    db.commit()
    return threat


def seed_feed(db: Session, name: str, cursor: str = "2026-11-01T00:00:00.000000000") -> None:
    """A feed past its first read, so what the test publishes counts as new."""
    db.add(ThreatFeed(name=name, cursor=cursor, seeded=True))


def record(
    osv_id: str,
    name: str = "lodash",
    ecosystem: str = "npm",
    *,
    fixed: str | None = "4.17.21",
    severity: str | None = "HIGH",
    aliases: list[str] | None = None,
    modified: str = "2026-11-05T10:00:00.5Z",
    **over: Any,
) -> dict[str, Any]:
    """An OSV record as the bucket serves it."""
    events: list[dict[str, str]] = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": fixed})
    doc: dict[str, Any] = {
        "schema_version": "1.9.2",
        "id": osv_id,
        "published": "2026-11-05T09:00:00Z",
        "modified": modified,
        "aliases": aliases or [],
        "summary": f"Hole in {name}",
        "affected": [
            {
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [{"type": "SEMVER", "events": events}],
            }
        ],
    }
    if severity:
        doc["database_specific"] = {"severity": severity}
    return {**doc, **over}


class FakeOsv:
    """A fake bucket and query API. `add` publishes a record; `affected` says which package
    versions the query API lists it for."""

    def __init__(self, ecosystems: tuple[str, ...] = ("npm",)) -> None:
        self.rows: dict[str, list[tuple[str, str]]] = {e: [] for e in ecosystems}
        self.records: dict[str, dict[str, Any]] = {}
        self.vulns: dict[tuple[str, str, str], list[str]] = {}
        self.queries: list[dict[str, Any]] = []
        self.etags: dict[str, str] = {}
        self.down: set[str] = set()
        self.query_down = False

    def add(
        self, doc: dict[str, Any], bucket: str = "npm", *, at: str | None = None
    ) -> dict[str, Any]:
        self.records[f"{bucket}/{doc['id']}"] = doc
        self.rows.setdefault(bucket, []).insert(0, (at or doc["modified"], doc["id"]))
        self.etags[bucket] = f'"{len(self.rows[bucket])}"'
        return doc

    def affected(self, osv_id: str, ecosystem: str, name: str, version: str) -> None:
        self.vulns.setdefault((ecosystem, name, version), []).append(osv_id)

    def _changes(self, request: httpx.Request, bucket: str) -> httpx.Response:
        if bucket in self.down:
            return httpx.Response(503)
        tag = self.etags.get(bucket, '"0"')
        if request.headers.get("if-none-match") == tag:
            return httpx.Response(304)
        text = "".join(f"{at},{i}\n" for at, i in self.rows.get(bucket, []))
        return httpx.Response(200, text=text, headers={"ETag": tag})

    def _record(self, request: httpx.Request) -> httpx.Response:
        key = request.url.path.lstrip("/").removesuffix(".json")
        doc = self.records.get(key)
        return httpx.Response(200, json=doc) if doc else httpx.Response(404)

    def _query(self, request: httpx.Request) -> httpx.Response:
        if self.query_down:
            return httpx.Response(503)
        body = json.loads(request.content)["queries"][0]
        self.queries.append(body)
        pkg = body["package"]
        ids = self.vulns.get((pkg["ecosystem"], pkg["name"], body["version"]), [])
        return httpx.Response(200, json={"results": [{"vulns": [{"id": i} for i in ids]}]})

    def mount(self, router: Any = respx) -> None:
        """Route the feed's URLs here (inside respx.mock)."""
        router.post(osv.QUERY_URL).mock(side_effect=self._query)
        for bucket in self.rows:
            router.get(f"{osv.BUCKET}/{bucket}/modified_id.csv").mock(
                side_effect=lambda r, b=bucket: self._changes(r, b)
            )
        for bucket in ("PyPI", "Debian", "Ubuntu"):
            router.get(f"{osv.BUCKET}/{bucket}/modified_id.csv").mock(
                side_effect=lambda r, b=bucket: self._changes(r, b)
            )
        router.get(url__regex=rf"^{osv.BUCKET}/.+\.json$").mock(side_effect=self._record)
