"""Sample for own-py-redos: request data matched against regexes with a repeat inside a repeat.
Uses: flask. Used by: tests/test_own_rules.py.
"""

import re

from flask import Flask, request

app = Flask(__name__)
TAGS = re.compile(r"^(\w+\s?)+$")


@app.route("/email", methods=["POST"])
def email():
    data = request.get_json()
    found = re.search(  # expect: own-py-redos
        r"^([a-z0-9]([-.\w]*[a-z0-9])*@([a-z0-9][-\w]*\.)+[a-z]{2,9})$",
        str(data.get("email")),
    )
    return {"ok": bool(found)}


@app.route("/tags")
def tags():
    return {"ok": bool(TAGS.match(request.args.get("tags", "")))}  # expect: own-py-redos


@app.route("/host")
def host():
    name = request.args.get("host", "")
    ok = re.match(r"^([a-z0-9-]+\.)+[a-z]{2,}$", name)  # expect: own-py-redos-nested
    return {"ok": bool(ok)}
