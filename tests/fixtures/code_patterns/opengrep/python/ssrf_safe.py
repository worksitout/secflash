"""Sample for sf-py-ssrf: must stay quiet. Fixed host, allow-list, or not the address."""
import requests
from flask import Flask, request

app = Flask(__name__)
ALLOWED = {"https://api.example.com/a"}


@app.route("/user")
def user():
    uid = request.args["id"]
    return requests.get(f"https://api.example.com/users/{uid}").text


@app.route("/plus")
def plus():
    return requests.get("https://api.example.com/users/" + request.args["id"]).text


@app.route("/allowed")
def allowed():
    url = request.args["url"]
    if url not in ALLOWED:
        return "no", 400
    return requests.get(url).text


@app.route("/checked")
def checked():
    url = request.args["url"]
    if not is_safe_url(url):
        return "no", 400
    return requests.get(url).text


@app.route("/login-server")
def login_server():
    server = request.args["server"]
    if not is_authorized_login_server(server):
        return "no", 400
    return requests.get(server + "/oauth/token").text


@app.route("/log", methods=["POST"])
def log():
    requests.post("https://api.example.com/log", data=request.form["text"])
    return "ok"
