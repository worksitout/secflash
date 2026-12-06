"""Sample for sf-py-deserialize: must stay quiet."""
import json
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/load", methods=["POST"])
def load():
    return str(json.loads(request.form["blob"]))


@app.route("/cfg", methods=["POST"])
def cfg():
    return str(yaml.safe_load(request.data)) + str(yaml.load(request.data, Loader=yaml.SafeLoader))


@app.route("/local")
def local():
    with open("cache.bin", "rb") as fh:
        return str(pickle.load(fh))
