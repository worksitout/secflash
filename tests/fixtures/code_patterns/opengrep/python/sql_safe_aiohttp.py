"""Sample for sf-py-sql (aiohttp, Tornado, Falcon): must stay quiet. Values travel as parameters
or as numbers, and the same words on something that is not the request are not request data: an
HTTP client's post() and text, a query builder's params, a parser's get_argument."""
import sqlite3

import aiohttp
import tornado.web
from aiohttp import web

db = sqlite3.connect("app.db")
routes = web.RouteTableDef()


@routes.get("/search")
async def search(request):
    db.execute("SELECT * FROM items WHERE name = ?", (request.query["q"],))
    return web.Response(text="ok")


@routes.get("/page/{n}")
async def page(request):
    n = int(request.match_info["n"])
    db.execute("SELECT * FROM items LIMIT 20 OFFSET %d" % n)
    return web.Response(text="ok")


@routes.post("/mail")
async def mail(request):
    form = await request.post()
    db.execute("SELECT * FROM users WHERE mail = ?", (form["mail"],))
    return web.Response(text="ok")


async def refresh():
    async with aiohttp.ClientSession() as client:
        answer = await client.post("https://api.example.com/prices")
        price = await answer.text()
    db.execute("UPDATE prices SET raw = '" + price + "'")


def report(builder, parser):
    wanted = builder.params
    column = parser.get_argument("column")
    db.execute("SELECT " + column + " FROM report WHERE kind = '" + wanted.query + "'")


class Search(tornado.web.RequestHandler):
    def get(self):
        db.execute("SELECT * FROM items WHERE name = ?", (self.get_argument("q"),))
        self.write("ok")


class Items:
    def on_get(self, req, resp):
        limit = int(req.params.get("limit", 20))
        db.execute("SELECT * FROM items LIMIT %d" % limit)
