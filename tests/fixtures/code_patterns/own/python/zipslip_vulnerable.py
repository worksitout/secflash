"""Sample for the own-py-zip rules: archive entries written under their own names."""
import os
import zipfile

from flask import Flask, request

app = Flask(__name__)


def unpack(path, target):
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():  # expect: own-py-zipslip
            out = os.path.join(target, name)
            with open(out, "wb") as fh:
                fh.write(archive.read(name))


@app.route("/import", methods=["POST"])
def import_theme():
    upload = request.files["theme"]
    with zipfile.ZipFile(upload) as archive:  # expect: own-py-unzip
        archive.extractall("themes")
    return {"ok": True}
