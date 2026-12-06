"""Sample for sf-py-deserialize: must be caught on the marked lines."""
import base64
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(base64.b64decode(request.form["blob"])))  # expect: sf-py-deserialize


@app.route("/cfg", methods=["POST"])
def cfg():
    return str(yaml.load(request.data, Loader=yaml.Loader))  # expect: sf-py-deserialize
