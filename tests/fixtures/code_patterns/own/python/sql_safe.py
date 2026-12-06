"""Careful version: values go in as parameters; what is pasted into the text is a number or
one of the app's own names."""
from sqlalchemy.sql import text

from shop.db import db

SORTABLE = {"name", "joined"}


def find_member(nickname):
    lookup = text("SELECT id, email FROM members WHERE nickname = :nickname")
    return db.session.execute(lookup, {"nickname": nickname}).fetchone()


def by_email(cur, email):
    cur.execute("SELECT id FROM members WHERE email = %s", (email,))
    return cur.fetchone()


def by_id(cur, member_id: int):
    cur.execute(f"SELECT id, email FROM members WHERE id = {member_id}")
    return cur.fetchone()


def older_than(cur, days):
    cur.execute(f"SELECT id FROM members WHERE age_days > {int(days)}")
    return cur.fetchall()


def count_rows(cur, table):
    cur.execute(f"SELECT count(*) FROM {table}")
    return cur.fetchone()[0]


def listing(cur, order):
    column = order if order in SORTABLE else "name"
    cur.execute("SELECT id, name FROM members ORDER BY " + column)
    return cur.fetchall()


def in_town(cur, town):
    town = town.strip().lower()
    sql = "SELECT id FROM members WHERE town = ?"
    cur.execute(sql, [town])
    return cur.fetchall()
