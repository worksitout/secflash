"""Careful sample for own-py-redos: linear regexes on request data, and a nested one only on a
value the code wrote itself.
Uses: flask. Used by: tests/test_own_rules.py.
"""

import re

from flask import Flask, request

app = Flask(__name__)
EMAIL = re.compile(r"^[\w.+-]+@[\w-]+\.[\w.-]+$")
WORDS = re.compile(r"^(\w+\s?)+$")


@app.route("/email", methods=["POST"])
def email():
    data = request.get_json()
    found = re.fullmatch(r"[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,255}", str(data.get("email")))
    return {"ok": bool(found) and bool(EMAIL.match(data.get("email", "")))}


@app.route("/greeting")
def greeting():
    fixed = "hello there"
    return {"ok": bool(WORDS.match(fixed)), "q": request.args.get("q", "")}
