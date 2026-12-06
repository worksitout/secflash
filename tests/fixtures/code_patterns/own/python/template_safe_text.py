"""Careful version: the template text is the app's own; the visitor's text is stored as data
and handed to the template as a value."""
import json
import os

from flask import Flask, redirect, render_template, render_template_string, request

app = Flask(__name__)
PAGES = os.path.join(app.root_path, "data", "pages")
LAYOUT = """{% extends "layout.html" %}
{% block main %}
<h2>{{ heading }}</h2>
<article>{{ body }}</article>
{% endblock %}
"""


@app.errorhandler(404)
def missing(err):
    page = """<html>
    <body>
    <h1>Nothing here</h1>
    <p>{{ where }}</p>
    </body>
    </html>
    """
    return render_template_string(page, where=request.url), 404


def save_page(slug, heading, body):
    with open(os.path.join(PAGES, slug + ".json"), "w") as handle:
        json.dump({"heading": heading, "body": body}, handle)


def scaffold(name):
    """A developer's helper: the name is the app's own, nothing a visitor sends."""
    return f"""{{% extends "{name}.html" %}}
{{% block main %}}{{% endblock %}}
"""


@app.route("/pages", methods=["POST"])
def new_page():
    save_page("page-1", request.form.get("heading", ""), request.form.get("body", ""))
    return redirect("/pages/page-1")


@app.route("/pages/page-1")
def show_page():
    with open(os.path.join(PAGES, "page-1.json")) as handle:
        page = json.load(handle)
    return render_template_string(LAYOUT, **page)


@app.route("/starter")
def starter():
    return render_template("starter.html", source=scaffold("layout"))
