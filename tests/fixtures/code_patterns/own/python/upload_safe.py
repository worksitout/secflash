"""Careful counterpart of upload_vulnerable.py: the ending is checked and the name made safe."""
import os

from flask import Flask, abort, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOADS = "uploads"
ALLOWED_EXTENSIONS = {".png", ".jpg"}


@app.route("/avatar", methods=["POST"])
def avatar():
    f = request.files["avatar"]
    if os.path.splitext(f.filename)[1].lower() not in ALLOWED_EXTENSIONS:
        abort(400)
    f.save(os.path.join(UPLOADS, secure_filename(f.filename)))
    return "ok"
