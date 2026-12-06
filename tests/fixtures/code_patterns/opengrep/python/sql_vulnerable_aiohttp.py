"""Sample for sf-py-sql (aiohttp, sqlite3): must be caught on the marked lines. One handler per
request name: the query, the URL parts, the raw query string, the form body and the text body."""
import sqlite3

from aiohttp import web

routes = web.RouteTableDef()
db = sqlite3.connect("app.db")


@routes.get("/search")
async def search(request):
    term = request.query["q"]
    db.execute("SELECT * FROM items WHERE name = '%s'" % term)  # expect: sf-py-sql
    return web.Response(text="ok")


@routes.get("/user/{name}")
async def user(request):
    name = request.match_info["name"]
    db.execute(f"SELECT * FROM users WHERE name = '{name}'")  # expect: sf-py-sql
    return web.Response(text="ok")


@routes.get("/raw")
async def raw(request):
    db.execute("SELECT * FROM items WHERE " + request.query_string)  # expect: sf-py-sql
    return web.Response(text="ok")


@routes.post("/mail")
async def mail(request):
    form = await request.post()
    db.execute("SELECT * FROM users WHERE mail = '" + form["mail"] + "'")  # expect: sf-py-sql
    return web.Response(text="ok")


@routes.post("/note")
async def note(request):
    body = await request.text()
    db.execute("INSERT INTO notes (body) VALUES ('" + body + "')")  # expect: sf-py-sql
    return web.Response(text="ok")
