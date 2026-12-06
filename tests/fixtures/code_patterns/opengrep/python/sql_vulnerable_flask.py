"""Sample for sf-py-sql (Flask, sqlite3, SQLAlchemy): must be caught on the marked lines."""
import sqlite3

from flask import Flask, request
from sqlalchemy import text

from .db import engine, session

app = Flask(__name__)


@app.route("/search")
def search():
    term = request.args.get("q")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM items WHERE name = '%s'" % term)  # expect: sf-py-sql
    return "ok"


@app.route("/user/<name>")
def user(name):
    session.execute(text(f"SELECT * FROM users WHERE name = '{name}'"))  # expect: sf-py-sql
    return "ok"


# Crosses a function inside this file (--taint-intrafile).
def by_mail(mail):
    return engine.execute("SELECT * FROM users WHERE mail = '" + mail + "'")  # expect: sf-py-sql


@app.route("/mail", methods=["POST"])
def find_mail():
    return str(by_mail(request.form["mail"]))
