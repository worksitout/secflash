"""Careful version: the signing secret comes from the environment, or is long and random."""
import os
import secrets

from flask import Flask

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY") or secrets.token_hex(32)
app.config["SECRET_KEY_NAME"] = "session"
SECRET_KEY_ENV = "SECRET_KEY"


class TestConfig:
    SECRET_KEY = "testing"


admin = Flask("admin")
admin.secret_key = os.urandom(24)
admin.secret_key_name = "admin"
