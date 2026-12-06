"""Sample for own-py-cookie-key and own-py-jwt-secret (a fallback): the secret is read from the
environment, and a short word written in the code is used whenever that is not set."""
import os

from flask import Flask


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret")  # expect: own-py-cookie-key
    JWT_SECRET_KEY: str = os.environ.get("JWT_SECRET_KEY", "changeme")  # expect: own-py-jwt-secret


class Other:
    SECRET_KEY = os.environ.get("SECRET_KEY") or "guess-me"  # expect: own-py-cookie-key


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("APP_SECRET", "topsecret")  # expect: own-py-cookie-key
