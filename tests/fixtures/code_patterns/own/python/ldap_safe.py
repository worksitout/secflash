"""Careful version: the visitor's text is escaped for a filter before it goes in, and a
search of something else (a text, a search index) is not an LDAP search."""
import re

import ldap
import ldap3
from flask import Flask, request
from ldap3.utils.conv import escape_filter_chars

app = Flask(__name__)
BASE = "ou=people,dc=shop,dc=example"


@app.route("/people")
def people():
    name = escape_filter_chars(request.args.get("name", ""))
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    conn.search(BASE, f"(&(objectClass=person)(uid={name}))", attributes=["cn"])
    return str(conn.entries)


@app.route("/mail")
def mail():
    directory = ldap.initialize("ldap://directory")
    wanted = "(mail=" + ldap.filter.escape_filter_chars(request.args["mail"]) + ")"
    return str(directory.search_s(BASE, ldap.SCOPE_SUBTREE, wanted))


@app.route("/find")
def find():
    word = request.args["word"]
    return str(bool(re.compile(r"\w+").search("some text", len(word))))
