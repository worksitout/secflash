"""Sample for own-py-template: the visitor's text becomes the template itself."""
from flask import Flask, render_template_string, request
from jinja2 import Environment, Template

app = Flask(__name__)
env = Environment()


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    page = "<h1>Hello " + name + "</h1>"
    return render_template_string(page)  # expect: own-py-template


@app.route("/card")
def card():
    return Template(request.form["layout"]).render()  # expect: own-py-template


@app.route("/note")
def note():
    body = request.values["body"]
    return env.from_string(f"<p>{body}</p>").render()  # expect: own-py-template


@app.route("/search", methods=["POST"])
def search():
    try:
        term = request.json["search"]
        rows = db.execute("SELECT * FROM t WHERE name = %s", (term,))
        return {"rows": list(rows)}
    except Exception as e:
        page = "<h3>%s</h3>" % str(e)
        return render_template_string(page), 500  # expect: own-py-template
