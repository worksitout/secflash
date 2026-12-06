"""Sample for the own-py-jwt rules: tokens read unchecked, "none" allowed, a short secret."""
import jwt
from flask import Flask

app = Flask(__name__)

SECRET = "changeme"


def who(token):
    return jwt.decode(token, options={"verify_signature": False})  # expect: own-py-jwt-noverify


def who_old(token):
    return jwt.decode(token, SECRET, verify=False)  # expect: own-py-jwt-noverify expect: own-py-jwt-secret


def who_any(token, key):
    return jwt.decode(token, key, algorithms=["HS256", "none"])  # expect: own-py-jwt-none


def issue(user_id):
    return jwt.encode({"sub": user_id}, "s3cret", algorithm="HS256")  # expect: own-py-jwt-secret


app.config["JWT_KEY"] = "dev"


def issue_from_settings(user_id):
    key = app.config["JWT_KEY"]
    return jwt.encode({"sub": user_id}, app.config["JWT_KEY"])  # expect: own-py-jwt-secret
