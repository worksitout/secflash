"""Sample for sf-py-sql (Tornado, sqlite3): must be caught on the marked lines. One handler per
method a Tornado handler reads the request with."""
import sqlite3

import tornado.web

db = sqlite3.connect("app.db")


class Search(tornado.web.RequestHandler):
    def get(self):
        term = self.get_argument("q")
        db.execute("SELECT * FROM items WHERE name = '%s'" % term)  # expect: sf-py-sql
        self.write("ok")


class Tags(tornado.web.RequestHandler):
    def get(self):
        tags = self.get_arguments("tag")
        db.execute("SELECT * FROM items WHERE tag IN (" + ",".join(tags) + ")")  # expect: sf-py-sql
        self.write("ok")


class Sorted(tornado.web.RequestHandler):
    def get(self):
        order = self.get_query_argument("order", "name")
        db.execute(f"SELECT * FROM items ORDER BY {order}")  # expect: sf-py-sql
        self.write("ok")


class Columns(tornado.web.RequestHandler):
    def get(self):
        cols = self.get_query_arguments("col")
        db.execute("SELECT " + ",".join(cols) + " FROM items")  # expect: sf-py-sql
        self.write("ok")


class Mail(tornado.web.RequestHandler):
    def post(self):
        mail = self.get_body_argument("mail")
        db.execute("SELECT * FROM users WHERE mail = '" + mail + "'")  # expect: sf-py-sql
        self.write("ok")


class Names(tornado.web.RequestHandler):
    def post(self):
        names = self.get_body_arguments("name")
        db.execute("DELETE FROM users WHERE name IN ('" + "','".join(names) + "')")  # expect: sf-py-sql
        self.write("ok")
