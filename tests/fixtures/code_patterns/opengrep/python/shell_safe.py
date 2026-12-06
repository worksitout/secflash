"""Sample for sf-py-shell: must stay quiet. No shell, a quoted value, a number or a fixed command."""
import os
import shlex
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping", methods=["POST"])
def ping():
    subprocess.run(["ping", "-c", "1", request.form["host"]], check=True)
    return "ok"


@app.route("/quoted", methods=["POST"])
def quoted():
    subprocess.run("ls " + shlex.quote(request.form["dir"]), shell=True, check=True)
    return "ok"


@app.route("/wait")
def wait():
    os.system("sleep %d" % int(request.args["n"]))
    return "ok"


@app.route("/uptime")
def uptime():
    os.system("uptime")
    return "ok"
