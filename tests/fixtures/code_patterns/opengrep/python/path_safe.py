"""Sample for sf-py-path: must stay quiet."""
import os

from flask import Flask, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
ROOT = os.path.realpath("files")


@app.route("/read")
def read():
    name = secure_filename(request.args["name"])
    with open(os.path.join(ROOT, name)) as fh:
        return fh.read()


@app.route("/get/<name>")
def get(name):
    return send_from_directory(ROOT, name)


@app.route("/base")
def base():
    return send_file(os.path.join(ROOT, os.path.basename(request.args["name"])))


@app.route("/checked")
def checked():
    full = os.path.realpath(os.path.join(ROOT, request.args["name"]))
    if not full.startswith(ROOT + os.sep):
        return "no", 400
    return send_file(full)


@app.route("/plain/<name>")
def plain(name):
    if "/" in name or ".." in name:
        return "no", 400
    return send_file(os.path.join(ROOT, name))


@app.route("/log")
def log():
    with open("access.log", "a") as fh:
        fh.write(request.args["name"])
    return "ok"
