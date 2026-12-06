"""Careful counterpart of errors_vulnerable.py: the traceback goes to the log, the visitor gets a
plain message."""
import logging
import traceback

from flask import Flask, jsonify

app = Flask(__name__)
log = logging.getLogger(__name__)


@app.route("/report")
def report():
    try:
        return jsonify(build_report())
    except Exception:
        log.error(traceback.format_exc())
        return jsonify({"error": "Something went wrong"}), 500
