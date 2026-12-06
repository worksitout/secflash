"""Careful version: the query is the app's own text and the visitor's value is passed in as
an XPath variable, or is a number."""
from flask import Flask, request
from lxml import etree

app = Flask(__name__)
STAFF = etree.parse("staff.xml")
BY_BADGE = etree.XPath("/staff/person[@badge=$badge]")


@app.route("/staff")
def staff():
    return str(BY_BADGE(STAFF, badge=request.args.get("badge", "")))


@app.route("/rooms")
def rooms():
    found = {}
    found["floor"] = request.args["floor"]
    found["kind"] = "office"
    return str(STAFF.xpath("//room[@kind='" + found["kind"] + "']"))


@app.route("/desks")
def desks():
    number = int(request.args["number"])
    return str(STAFF.xpath(f"//desk[{number}]"))


@app.route("/teams")
def teams():
    team = request.args.get("team", "")
    if "'" in team:
        return "No such team", 404
    query = f"//team[@name='{team}']"
    return str(STAFF.xpath(query))


@app.route("/sites")
def sites():
    site = request.args.get("site", "")
    return str(STAFF.xpath("//site[@name='%s']" % site.replace("'", "&apos;")))


@app.route("/all")
def everyone():
    return str(STAFF.xpath("//person", smart_strings=False))
