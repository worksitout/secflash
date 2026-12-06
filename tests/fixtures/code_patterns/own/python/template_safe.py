"""Careful version: the template is the app's own text and the visitor's text is a value."""
from flask import Flask, render_template_string, request
from jinja2 import Template

app = Flask(__name__)
LAYOUT = Template("<b>{{ title }}</b>")


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


@app.route("/count")
def count():
    n = int(request.args.get("n", "1"))
    return render_template_string("<p>" + str(n) + " items</p>")


@app.route("/title")
def title():
    return LAYOUT.render(title=request.args["t"])


@app.route("/report")
def report():
    try:
        rows = load_report()
        return {"rows": rows}
    except Exception as e:
        page = "<h3>%s</h3>" % str(e)
        return render_template_string(page), 500
