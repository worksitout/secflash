"""Sample for sf-py-xss (Flask, Django, FastAPI): must be caught on the marked lines."""
from django.http import HttpResponse
from django.utils.safestring import mark_safe
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from flask import Flask, make_response, render_template_string, request

app = Flask(__name__)
api = FastAPI()


@app.route("/hello")
def hello():
    return "<h1>Hello " + request.args["name"] + "</h1>"  # expect: sf-py-xss


@app.route("/fmt")
def fmt():
    html = "<p>{}</p>".format(request.args["c"])
    return html  # expect: sf-py-xss


@app.route("/resp/<name>")
def resp(name):
    return make_response(f"<b>{name}</b>")  # expect: sf-py-xss


@app.route("/tpl")
def tpl():
    return render_template_string("<p>" + request.args["c"] + "</p>")  # expect: sf-py-xss


def view(request):
    return HttpResponse("<p>%s</p>" % request.GET["c"])  # expect: sf-py-xss


def badge(request):
    return mark_safe("<b>" + request.GET["c"] + "</b>")  # expect: sf-py-xss


@api.get("/page")
def page(name: str):
    return HTMLResponse(f"<h1>{name}</h1>")  # expect: sf-py-xss
