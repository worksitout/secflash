"""Sample for own-py-xss: the view fills a template value from the request, and the template
(templates/xss_vulnerable_search.html) prints it with |safe. The place is in the template."""
from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return render_template("xss_vulnerable_search.html", query=q, title="Search")
