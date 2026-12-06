"""Sample for sf-py-shell, first half of a two-file case (Flask): the form value is read here and
handed on. The command runs in shell_vulnerable_split_service.py, where it must be caught."""
from flask import Flask, request

from python.shell_vulnerable_split_service import ping_host

app = Flask(__name__)


@app.route("/hosts/ping", methods=["POST"])
def ping_from_form():
    ping_host(request.form["host"])
    return "sent"
