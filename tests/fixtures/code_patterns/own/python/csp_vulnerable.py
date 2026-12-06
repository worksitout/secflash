"""Sample for own-py-csp: a policy whose nonce is written in the code, the same for every page."""
from flask import Flask

app = Flask(__name__)


@app.after_request
def policy(response):
    response.headers["Content-Security-Policy"] = "script-src 'self' 'nonce-c2FtZW5vbmNl'"  # expect: own-py-csp
    return response
