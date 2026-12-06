"""Sample for own-py-upload (Flask): the upload is saved under the name the browser sent, with no
check of its type."""
import os

from flask import Flask, request

app = Flask(__name__)
UPLOADS = "static/uploads"


@app.route("/avatar", methods=["POST"])
def avatar():
    f = request.files["avatar"]
    f.save(os.path.join(UPLOADS, f.filename))  # expect: own-py-upload
    return "ok"
