"""Sample for sf-py-sql (Falcon and Flask's less usual request names, sqlite3): must be caught
on the marked lines."""
import sqlite3

import falcon
from flask import Flask, request

db = sqlite3.connect("app.db")
app = Flask(__name__)


class Items:
    def on_get(self, req, resp):
        term = req.params.get("q")
        db.execute("SELECT * FROM items WHERE name = '%s'" % term)  # expect: sf-py-sql
        resp.status = falcon.HTTP_200


class Raw:
    def on_get(self, req, resp):
        db.execute("SELECT * FROM items WHERE " + req.query_string)  # expect: sf-py-sql
        resp.status = falcon.HTTP_200


@app.before_request
def audit():
    name = request.view_args["name"]
    db.execute(f"INSERT INTO seen (name) VALUES ('{name}')")  # expect: sf-py-sql


@app.errorhandler(404)
def missing(error):
    raw = request.query_string.decode()
    db.execute("INSERT INTO misses (query) VALUES ('" + raw + "')")  # expect: sf-py-sql
    return "not found", 404
