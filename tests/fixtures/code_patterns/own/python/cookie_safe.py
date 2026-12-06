"""Careful counterpart of cookie_vulnerable.py: the sign-in cookie keeps both marks; a cookie that
is being deleted, or holds the CSRF token the page reads, may go without."""
from flask import Flask, make_response, redirect

app = Flask(__name__)
app.config["SESSION_COOKIE_HTTPONLY"] = True
SESSION_COOKIE_SECURE = True


@app.route("/login", methods=["POST"])
def login():
    response = make_response(redirect("/"))
    response.set_cookie("session", new_token(), httponly=True, secure=True, samesite="Lax")
    response.set_cookie("csrf_token", csrf_token())
    return response


@app.route("/logout")
def logout():
    response = make_response(redirect("/"))
    response.set_cookie("session", "", expires=0)
    return response
