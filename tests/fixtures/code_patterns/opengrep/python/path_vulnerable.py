"""Sample for sf-py-path (Flask, Django, FastAPI): must be caught on the marked lines."""
import os
from pathlib import Path

import yaml
from django.http import HttpResponse
from fastapi import FastAPI
from fastapi.responses import FileResponse
from flask import Flask, request, send_file

app = Flask(__name__)
api = FastAPI()
ROOT = Path("files")


@app.route("/read")
def read():
    with open(os.path.join("files", request.args["name"])) as fh:  # expect: sf-py-path
        return fh.read()


@app.route("/get/<name>")
def get(name):
    return send_file("files/" + name)  # expect: sf-py-path


def remove(request):
    os.remove("uploads/" + request.POST["name"])  # expect: sf-py-path
    return HttpResponse("ok")


@api.get("/file")
def file(name: str):
    return FileResponse(f"files/{name}")  # expect: sf-py-path


@api.get("/text")
def text(name: str):
    return (ROOT / name).read_text()  # expect: sf-py-path


# A YAML load of what's in the file is not request data: only the path is flagged.
@app.route("/named")
def named():
    with open("configs/" + request.args["name"]) as fh:  # expect: sf-py-path
        return str(yaml.load(fh, Loader=yaml.Loader))
