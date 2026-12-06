"""Apps: list (live ones, or the archived ones), add, view, edit. Approving, pausing, archiving
and deleting are in app.routes.app_state. Adding an app starts no scan: the first scan is picked
in the New scan pop-up. (Uptime monitoring starts on its own.)
A member may edit only the settings in
app.services.roles.MEMBER_APP_FIELDS (so preview patterns, the approval in advance for preview
addresses, are an admin's; core.preview_patterns checks them).

Every app address goes through the SSRF guard's name and port checks when added, and again when
an admin changes it (POST /:id/address, app.services.app_address). The SBOM download
is the newest one the code scan stored (app.services.sbom); any logged-in user may download it.
GitHub issues and pull request reviews turn on only for a private repo, and stop when the repo is
unlinked or changed.
Muting an app's alerts (app.services.alert_mute) is an admin's setting like the rest.
A repo-only app (app.services.app_kind) is added with a repo and no address: it has no pages,
and what needs an address answers 400; its repo can't be unlinked.
The edit's settings are applied by app.services.app_update, which also checks a linked repo.
Uses: core.targets, app.services (app_update, projects, sbom, app_address, app_kind, app_lookup,
alert_mute, discover, limits, repo_hosts), app.models.
Used by: app.main; get_app, app_out, apps_out, get_project and create_site_app by other routes.
"""

import re

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.db import INCLUDE_ARCHIVED, get_db
from app.deps import admin_user, current_user
from app.models import App, AppPage, CheckResult, Finding, User
from app.schemas.apps import (
    AddressChange,
    AddressChangeOut,
    AppCreate,
    AppOut,
    AppUpdate,
    DiscoveredPage,
    DiscoverOut,
    SeverityCounts,
)
from app.schemas.scans import CheckResultOut
from app.services import alert_mute, limits, repo_hosts, sbom
from app.services.app_address import AddressRefused, change_address
from app.services.app_kind import file_label
from app.services.app_lookup import find_app, taken
from app.services.app_update import apply_update, checked_repo, get_project, need_site
from app.services.discover import discover_pages
from app.services.events import log_event
from app.services.projects import default_project
from app.services.roles import MEMBER_APP_FIELDS, check_member_fields, refuse_member
from app.visibility import ARCHIVED
from core.targets import TargetBlocked, check_url, normalize_app_url

router = APIRouter(prefix="/api/apps", tags=["apps"])


def apps_out(db: Session, apps: list[App]) -> list[AppOut]:
    """app_out for many apps with one count query, not one per app (the shell lists every app
    about every 15 seconds)."""
    counts: dict[int, dict[str, int]] = {}
    if apps:
        for app_id, severity, n in db.execute(
            select(Finding.app_id, Finding.severity, func.count())
            .where(Finding.app_id.in_([a.id for a in apps]), Finding.status == "open")
            .group_by(Finding.app_id, Finding.severity)
        ):
            counts.setdefault(app_id, {})[severity] = n
    out = []
    hosts = {key: repo_hosts.host_of(db, key) for key in {repo_hosts.host_key(a) for a in apps}}
    for app in apps:
        one = AppOut.model_validate(app)
        one.repo_host = repo_hosts.host_key(app)
        one.repo_url = hosts[one.repo_host].repo_url(app.repo) if app.repo else None
        mine = counts.get(app.id, {})
        one.test_login_set = bool(app.test_login_pass_enc)
        one.custom_header_set = bool(app.custom_header_value_enc)
        one.alerts_mute_active = alert_mute.is_active(app)
        one.open_issues = SeverityCounts(
            critical=mine.get("critical", 0),
            medium=mine.get("medium", 0),
            info=mine.get("info", 0),
        )
        out.append(one)
    return out


def app_out(db: Session, app: App) -> AppOut:
    return apps_out(db, [app])[0]


def get_app(db: Session, app_id: int) -> App:
    """The app, archived or not (a request about one app may name an archived one, for example to
    start a scan the gate then refuses in plain words); 404 for one in Trash or gone."""
    db.info[INCLUDE_ARCHIVED] = True
    app = db.get(App, app_id)
    if app is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such app")
    return app


@router.get("", response_model=list[AppOut])
def list_apps(
    project_id: int | None = None,
    archived: bool = False,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> list[AppOut]:
    """The live apps, or with ?archived=true only the archived ones (the Archived view)."""
    q = select(App).options(selectinload(App.pages)).order_by(App.name)
    if archived:
        db.info[INCLUDE_ARCHIVED] = True
        q = q.where(App.status == ARCHIVED)
    if project_id is not None:
        q = q.where(App.project_id == project_id)
    return apps_out(db, list(db.scalars(q)))


@router.post("", response_model=AppOut, status_code=201)
def add_app(
    body: AppCreate, db: Session = Depends(get_db), user: User = Depends(current_user)
) -> AppOut:
    """A website app (url), or a repo-only app (repo and no url): it runs the code scan only.
    Linking a repo is an admin's setting (app.services.roles), so only an admin names one here."""
    if (body.repo or "").strip() and not user.is_admin:
        raise refuse_member("adding an app with a GitHub repo")
    if not (body.url or "").strip():
        if not (body.repo or "").strip():
            raise HTTPException(422, "give the app's address, or a GitHub repo for a repo-only app")
        limits.check_app(db)
        return add_repo_only(db, body)
    return app_out(db, create_site_app(db, body))


def create_site_app(db: Session, body: AppCreate) -> App:
    """Adds a website app and commits. Every website app added in the dashboard comes through
    here (Add app, and the Cloud page's import), so the plan limit, the SSRF guard's name and port
    checks and the duplicate check always run. It starts no scan."""
    limits.check_app(db)
    try:
        origin, host, port = normalize_app_url(body.url or "")
        check_url(origin, [port] if port else [])
    except TargetBlocked as exc:
        raise HTTPException(422, f"can't add this app: {exc}") from exc
    if (found := find_app(db, url=origin)) is not None:
        raise taken(found, "this app is already added")
    linked = (body.repo or "").strip()
    repo = checked_repo(db, linked, body.repo_host) if linked else None
    project = (
        get_project(db, body.project_id) if body.project_id is not None else default_project(db)
    )
    app = App(
        project_id=project.id,
        name=body.name.strip() or host,
        url=origin,
        host=host,
        repo=repo,
        repo_host=(body.repo_host if repo else None) or repo_hosts.GITHUB,
        status="active",
        added_via="dashboard",
        allowed_ports=[port] if port else [],
    )
    app.pages.append(AppPage(url=origin + "/", label="Home"))
    db.add(app)
    db.flush()
    log_event(db, "app_added", f"{app.name} added", app_id=app.id, actor="user")
    db.commit()
    return app


def add_repo_only(db: Session, body: AppCreate) -> AppOut:
    """A repo-only app: a repo and no website, so no pages, uptime or web checks."""
    repo_host = body.repo_host or repo_hosts.GITHUB
    repo = checked_repo(db, body.repo or "", repo_host)
    if (found := find_app(db, repo=repo, repo_host=repo_host)) is not None:
        raise taken(found, "an app for this repo is already added")
    project = (
        get_project(db, body.project_id) if body.project_id is not None else default_project(db)
    )
    app = App(
        project_id=project.id,
        name=body.name.strip() or repo.rsplit("/", 1)[1],
        url=None,
        host=None,
        repo=repo,
        repo_host=repo_host,
        status="active",
        added_via="dashboard",
    )
    db.add(app)
    db.flush()
    log_event(db, "app_added", f"{app.name} added (repo only: {repo})", app_id=app.id, actor="user")
    db.commit()
    return app_out(db, app)


@router.get("/{app_id}", response_model=AppOut)
def read_app(app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)) -> AppOut:
    return app_out(db, get_app(db, app_id))


@router.patch("/{app_id}", response_model=AppOut)
def update_app(
    app_id: int,
    body: AppUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> AppOut:
    # The settings sent are applied by app.services.app_update; a member's only those in
    # MEMBER_APP_FIELDS.
    app = get_app(db, app_id)
    changed = {k for k, v in body.model_dump().items() if v is not None}
    check_member_fields(user, changed, MEMBER_APP_FIELDS, "these app settings")
    apply_update(db, app, body)
    db.commit()
    return app_out(db, app)


@router.post("/{app_id}/address", response_model=AddressChangeOut)
def change_app_address(
    app_id: int,
    body: AddressChange,
    db: Session = Depends(get_db),
    _: User = Depends(admin_user),
) -> AddressChangeOut:
    """Move the app to a new address (admins only; app.services.app_address): the SSRF guard
    checks it like a new app, pages, issues and the custom header move to it, Gatus follows."""
    app = get_app(db, app_id)
    try:
        moved = change_address(db, app, body.url, remove_header=body.remove_custom_header)
    except AddressRefused as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    db.commit()
    d = moved.as_dict()
    d.pop("new_url")
    return AddressChangeOut(app=app_out(db, app), **d)


@router.post("/{app_id}/discover", response_model=DiscoverOut)
def discover_route(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> DiscoverOut:
    """Read the app's robots.txt, sitemap and home-page links (through the SSRF guard) and return
    the paths found, so the owner can tick which pages to scan. Read-only; stores nothing."""
    app = get_app(db, app_id)
    url, host = need_site(app)
    found = discover_pages(url, host, list(app.allowed_ports or []))
    return DiscoverOut(
        paths=[p for p, _ in found],
        pages=[DiscoveredPage(path=p, source=src) for p, src in found],
    )


@router.get(
    "/{app_id}/sbom",
    response_class=Response,
    responses={200: {"content": {"application/vnd.cyclonedx+json": {}}}},
)
def download_sbom(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> Response:
    """The newest SBOM (CycloneDX JSON) of the app's repo, made by its last code scan."""
    app = get_app(db, app_id)
    found = sbom.read(db, app)
    if found is None:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "No SBOM yet: run a report with the code scan"
        )
    row, raw = found
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", row.repo or "").strip("-") or file_label(app)
    return Response(
        content=raw,
        media_type="application/vnd.cyclonedx+json",
        headers={
            "Content-Disposition": f'attachment; filename="{name}-{row.commit[:12]}.cdx.json"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/{app_id}/results", response_model=list[CheckResultOut])
def latest_results(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> list[CheckResult]:
    """The newest raw result per check for this app (headers seen, DNS records, ...)."""
    get_app(db, app_id)
    newest = (
        select(CheckResult.source, func.max(CheckResult.id).label("id"))
        .where(CheckResult.app_id == app_id)
        .group_by(CheckResult.source)
        .subquery()
    )
    return list(db.scalars(select(CheckResult).join(newest, CheckResult.id == newest.c.id)))
