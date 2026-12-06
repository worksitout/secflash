"""The one place that hides Trash and Archive from every read.

A listener on every ORM SELECT adds a filter for: apps, projects and reports (scans) in Trash;
apps that are archived; and every row that belongs to a trashed or archived app (issues, scans,
alerts, speed runs and so on). So no list, count, job, alert, MCP tool, export or schedule can see
them, whoever wrote the query. Events are left out on purpose: the log keeps its history.

Opt back in on a session with `db.info[INCLUDE_TRASHED] = True` (the Trash page, the purge, a
duplicate check) or per statement with `.execution_options(include_trashed=True)`. Archived rows
come back the same way with INCLUDE_ARCHIVED: set by app.db.get_db for a request that opens one
app, report or issue, and by the Archived view.

Uses: SQLAlchemy ORM events, app.db, app.models. Used by: every database read (loaded by
app.models), app.services (trash, archive, app_lookup), app.routes.
"""

from functools import cache

from sqlalchemy import ColumnElement, and_, event, exists, or_, true
from sqlalchemy.orm import ORMExecuteState, Session, with_loader_criteria
from sqlalchemy.orm.util import LoaderCriteriaOption

from app.db import INCLUDE_ARCHIVED, Base

INCLUDE_TRASHED = "include_trashed"
ARCHIVED = "archived"


def _wanted(state: ORMExecuteState, key: str) -> bool:
    return bool(state.execution_options.get(key) or state.session.info.get(key))


@cache
def _options(trashed_ok: bool, archived_ok: bool) -> tuple[LoaderCriteriaOption, ...]:
    from app.models import App, Event, Project, Scan  # late: the models import this module

    apps = App.__table__.alias("hidden_apps")
    hidden: list[ColumnElement[bool]] = []
    if not trashed_ok:
        hidden.append(apps.c.deleted_at.is_not(None))
    if not archived_ok:
        hidden.append(apps.c.status == ARCHIVED)

    def owner_is_open(app_id: ColumnElement[int]) -> ColumnElement[bool]:
        if not hidden:
            return true()
        return ~exists().where(apps.c.id == app_id, or_(*hidden))

    own_app: list[ColumnElement[bool]] = []  # an app is checked on its own columns
    if not trashed_ok:
        own_app.append(App.deleted_at.is_(None))
    if not archived_ok:
        own_app.append(App.status != ARCHIVED)
    found: list[LoaderCriteriaOption] = []
    if own_app:
        found.append(
            with_loader_criteria(
                App, and_(*own_app), include_aliases=True, propagate_to_loaders=False
            )
        )
    if not trashed_ok:
        project_open = Project.deleted_at.is_(None)
        found.append(
            with_loader_criteria(
                Project, project_open, include_aliases=True, propagate_to_loaders=False
            )
        )
    for mapper in Base.registry.mappers:
        cls = mapper.class_
        if cls in (App, Event) or "app_id" not in mapper.columns:
            continue
        if not any(fk.column.table.name == "apps" for fk in mapper.columns["app_id"].foreign_keys):
            continue
        criterion = owner_is_open(cls.app_id)
        if cls is Scan and not trashed_ok:
            criterion = and_(Scan.deleted_at.is_(None), criterion)
        found.append(
            with_loader_criteria(cls, criterion, include_aliases=True, propagate_to_loaders=False)
        )
    return tuple(found)


@event.listens_for(Session, "do_orm_execute")
def _hide_trashed_and_archived(state: ORMExecuteState) -> None:
    if not state.is_select:
        return
    options = _options(_wanted(state, INCLUDE_TRASHED), _wanted(state, INCLUDE_ARCHIVED))
    if options:
        state.statement = state.statement.options(*options)
