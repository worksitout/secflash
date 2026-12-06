"""Careful counterpart of xss_vulnerable_view.py: the template (templates/xss_safe_search.html)
escapes the request's value and marks only the app's own HTML as safe."""
import markdown
from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/find")
def find():
    q = request.args.get("q", "")
    intro = markdown.markdown(open("intro.md").read())
    return render_template("xss_safe_search.html", query=q, intro=intro)
