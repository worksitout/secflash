"""Sample for own-py-redirect (Flask): the visitor picks where the redirect goes."""
from flask import Flask, redirect, request

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    target = request.args.get("next")
    return redirect(target)  # expect: own-py-redirect


@app.route("/out")
def out():
    return redirect(request.args["url"], code=302)  # expect: own-py-redirect


@app.route("/back")
def back():
    target = request.args.get("to")
    if not target:
        target = ""
    return redirect(target)  # expect: own-py-redirect


@app.route("/on")
def on():
    kept = {}
    kept["home"] = "/"
    kept["next"] = request.args["next"]
    steps = []
    steps.append(kept["next"])
    return redirect(steps[0])  # expect: own-py-redirect


@app.route("/site")
def site():
    return redirect(f"{request.args['site']}/welcome")  # expect: own-py-redirect
