"""Sample for own-py-ldap: text from the request becomes part of an LDAP search filter, so
the visitor can widen the search to every entry."""
import ldap
import ldap3
from flask import Flask, request

app = Flask(__name__)
BASE = "ou=people,dc=shop,dc=example"


@app.route("/people")
def people():
    name = request.args.get("name")
    wanted = f"(&(objectClass=person)(uid={name}))"
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    conn.search(BASE, wanted, attributes=["cn"])  # expect: own-py-ldap
    return str(conn.entries)


@app.route("/teams")
def teams():
    conn = ldap3.Connection(ldap3.Server("ldap://directory"), auto_bind=True)
    conn.search(search_base=BASE, search_filter="(ou=%s)" % request.args["team"])  # expect: own-py-ldap
    return str(conn.entries)


@app.route("/mail")
def mail():
    directory = ldap.initialize("ldap://directory")
    wanted = "(mail=" + request.args["mail"] + ")"
    return str(directory.search_s(BASE, ldap.SCOPE_SUBTREE, wanted))  # expect: own-py-ldap
