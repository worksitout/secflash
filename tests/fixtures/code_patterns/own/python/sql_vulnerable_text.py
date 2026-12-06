"""Sample for own-py-sql (a condition on its own): SQLAlchemy's text() is given a condition
with a value the function was handed pasted into it."""
from sqlalchemy import text

from shop.models import Note


def notes(session, shown=True, wanted=None):
    found = session.query(Note).filter_by(shown=shown)
    if wanted:
        found = found.filter(text("title = '%s' or body = '%s'" % (wanted, wanted)))  # expect: own-py-sql
    return found.all()


def by_author(session, author):
    return session.query(Note).filter(text(f"author like '{author}%'")).all()  # expect: own-py-sql
