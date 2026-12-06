"""Sample for own-py-errors (Flask): the traceback sent to the visitor."""
import traceback

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/report")
def report():
    try:
        return jsonify(build_report())
    except Exception:
        return jsonify({"error": traceback.format_exc()}), 500  # expect: own-py-errors
