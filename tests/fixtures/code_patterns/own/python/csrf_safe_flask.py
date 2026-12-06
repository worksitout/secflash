"""Careful version (Flask-WTF): the automatic check is off because the app runs the check
itself before each request, for signed-in visitors."""
from flask import Flask
from flask_login import current_user
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect()
csrf.init_app(app)
app.config["WTF_CSRF_CHECK_DEFAULT"] = False


@app.before_request
def check_csrf():
    if current_user.is_authenticated:
        csrf.protect()
