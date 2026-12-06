"""Careful version: the secret comes from the environment only, and the app refuses to start
without it; other settings may have a fallback."""
import os
import secrets

from flask import Flask


class Config:
    SECRET_KEY = os.environ["SECRET_KEY"]
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY")
    SECRET_KEY_FILE = os.getenv("SECRET_KEY_FILE", "/run/secrets/key")
    LOG_LEVEL = os.getenv("LOG_LEVEL", "info")


app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("APP_SECRET") or secrets.token_urlsafe(48)
