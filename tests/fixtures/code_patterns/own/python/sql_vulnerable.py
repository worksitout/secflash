"""Sample for own-py-sql: SQL text filled with a value the function was handed. The request is
read by the caller, in another file."""
from sqlalchemy.sql import text

from shop.db import db


def find_member(nickname):
    lookup = f"SELECT id, email FROM members WHERE nickname = '{nickname}'"  # expect: own-py-sql
    return db.session.execute(text(lookup)).fetchone()


def by_email(cur, email):
    cur.execute("SELECT id FROM members WHERE email = '%s'" % email)  # expect: own-py-sql
    return cur.fetchone()


def rename(conn, member_id, name):
    conn.execute("UPDATE members SET name = '" + name + "' WHERE id = 1")  # expect: own-py-sql


def in_town(cur, town):
    sql = "SELECT id FROM members WHERE town = '{}'".format(town)  # expect: own-py-sql
    cur.execute(sql)
    return cur.fetchall()


def add(cur, nickname, email):
    cur.execute(f"INSERT INTO members (nickname, email) VALUES ('{nickname}', '{email}')")  # expect: own-py-sql
