"""Careful version: the condition's values are bound, and a column name is the app's own."""
from sqlalchemy import text

from shop.models import Note


def notes(session, shown=True, wanted=None):
    found = session.query(Note).filter_by(shown=shown)
    if wanted:
        found = found.filter(text("title = :wanted or body = :wanted")).params(wanted=wanted)
    return found.all()


def ordered(session, column):
    return session.query(Note).order_by(text("%s desc" % column)).all()


def label(text_of, name):
    return text_of("name = '%s'" % name)
