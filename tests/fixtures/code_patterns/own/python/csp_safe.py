"""Careful counterpart of csp_vulnerable.py: a new nonce for every answer."""
import secrets

from flask import Flask, g

app = Flask(__name__)


@app.after_request
def policy(response):
    g.nonce = secrets.token_urlsafe(16)
    response.headers["Content-Security-Policy"] = f"script-src 'self' 'nonce-{g.nonce}'"
    return response
