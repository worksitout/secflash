"""Database engine, session factory and the declarative Base for all tables.

Uses: SQLAlchemy 2, psycopg 3, core.config.
Used by: app.models, app.routes (get_db), worker.queue, worker.main, tests.
A request that names one app, report or issue (in its path, or as ?app_id=) gets a session that
also sees archived rows (app.visibility); every other request leaves them out.
"""

from collections.abc import Iterator
from datetime import UTC, datetime
from functools import lru_cache

from fastapi import Request
from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from core.config import get_settings

# Session.info key: this session also sees archived apps and what belongs to them.
INCLUDE_ARCHIVED = "include_archived"
ONE_THING = ("app_id", "scan_id", "finding_id")


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(UTC)


@lru_cache
def get_engine() -> Engine:
    return create_engine(get_settings().database_url, pool_pre_ping=True, future=True)


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_db(request: Request) -> Iterator[Session]:
    db = get_sessionmaker()()
    if any(k in request.path_params or k in request.query_params for k in ONE_THING):
        db.info[INCLUDE_ARCHIVED] = True
    try:
        yield db
    finally:
        db.close()
