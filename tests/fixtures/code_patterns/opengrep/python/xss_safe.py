"""Sample for sf-py-xss: must stay quiet. Escaped, JSON, or a rendered template."""
from html import escape as esc

from django.http import HttpResponse
from django.utils.html import escape
from fastapi import FastAPI
from flask import Flask, jsonify, render_template, request

from .models import find_user

app = Flask(__name__)
api = FastAPI()


@app.route("/hello")
def hello():
    return "<h1>Hello " + esc(request.args["name"]) + "</h1>"


@app.route("/data")
def data():
    return jsonify(name=request.args["name"])


@app.route("/dict")
def as_dict():
    return {"name": request.args["name"]}


@app.route("/page")
def page():
    return render_template("page.html", name=request.args["name"])


@app.route("/user")
def user():
    return find_user(request.args["id"])


def view(request):
    return HttpResponse("<p>%s</p>" % escape(request.GET["c"]))


@api.get("/echo")
def echo(name: str):
    return name
