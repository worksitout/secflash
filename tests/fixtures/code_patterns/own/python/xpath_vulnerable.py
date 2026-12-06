"""Sample for own-py-xpath: text from the request becomes part of an XPath query, so the
visitor can change what the query asks for."""
from urllib.parse import unquote_plus

import elementpath
from flask import Flask, request
from lxml import etree

app = Flask(__name__)
STAFF = etree.parse("staff.xml")


@app.route("/staff")
def staff():
    badge = request.args.get("badge")
    if not badge:
        badge = ""
    query = f"/staff/person[@badge='{badge}']"
    return str(STAFF.xpath(query))  # expect: own-py-xpath


@app.route("/rooms")
def rooms():
    found = {}
    found["floor"] = request.args["floor"]
    find = etree.XPath("//room[@floor='" + found["floor"] + "']")  # expect: own-py-xpath
    return str(find(STAFF))


@app.route("/desks")
def desks():
    wing = unquote_plus(request.cookies.get("wing", ""))
    return str(elementpath.select(STAFF, "//desk[@wing='%s']" % wing))  # expect: own-py-xpath
