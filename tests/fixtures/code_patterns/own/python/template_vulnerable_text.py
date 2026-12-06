"""Sample for own-py-template: the request's address becomes the template, and a template file
is written with the visitor's text in it (the request is read in another function)."""
import os

from flask import Flask, redirect, render_template, render_template_string, request

app = Flask(__name__)
PAGES = os.path.join(app.root_path, "templates", "pages")


@app.errorhandler(404)
def missing(err):
    page = """<html>
    <body>
    <h1>Nothing here</h1>
    <p>%s</p>
    </body>
    </html>
    """ % request.url
    return render_template_string(page), 404  # expect: own-py-template


def save_page(slug, heading, body):
    text = f"""{{% extends "layout.html" %}} {{# expect: own-py-template #}}
{{% block main %}}
<h2>{ heading }</h2>
<article>{ body }</article>
{{% endblock %}}
"""
    with open(os.path.join(PAGES, slug + ".html"), "w") as handle:
        handle.write(text)


@app.route("/pages", methods=["POST"])
def new_page():
    heading = request.form.get("heading", "")
    save_page("page-1", heading, request.form.get("body", ""))
    return redirect("/pages/page-1")


@app.route("/pages/page-1")
def show_page():
    return render_template("pages/page-1.html")
