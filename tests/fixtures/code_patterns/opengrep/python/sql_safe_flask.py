"""Sample for sf-py-sql: must stay quiet. Values travel as parameters or as numbers."""
import sqlite3

from flask import Flask, request
from sqlalchemy import select, text

from .db import session
from .models import User

app = Flask(__name__)


@app.route("/search")
def search():
    term = request.args.get("q")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM items WHERE name = ?", (term,))
    return "ok"


@app.route("/page")
def page():
    n = int(request.args.get("n"))
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM items LIMIT 20 OFFSET %d" % n)
    return "ok"


@app.route("/user/<name>")
def user(name):
    session.execute(text("SELECT * FROM users WHERE name = :n"), {"n": name})
    session.execute(select(User).where(User.name == name))
    stmt = select(User).filter_by(name=name)
    session.execute(stmt)
    return "ok"
