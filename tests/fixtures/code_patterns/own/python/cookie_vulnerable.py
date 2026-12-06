"""Sample for own-py-cookie (Flask): the session cookie's marks switched off, and a sign-in cookie
set without HttpOnly (Flask leaves it off unless asked)."""
from flask import Flask, make_response, redirect

app = Flask(__name__)
app.config["SESSION_COOKIE_HTTPONLY"] = False  # expect: own-py-cookie
REMEMBER_COOKIE_SECURE = False  # expect: own-py-cookie


@app.route("/login", methods=["POST"])
def login():
    response = make_response(redirect("/"))
    response.set_cookie("session", new_token(), max_age=30 * 24 * 3600)  # expect: own-py-cookie
    return response
