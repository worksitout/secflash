"""Careful version: the signature is checked with a key from the environment."""
import os

import jwt
import requests

SECRET = os.environ["JWT_SECRET"]


def who(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"])


def issue(user_id):
    return jwt.encode({"sub": user_id}, SECRET, algorithm="HS256")


def ping(url):
    # Not a token check: this one belongs to the certificate rule.
    return requests.get(url, verify=False, timeout=5)
