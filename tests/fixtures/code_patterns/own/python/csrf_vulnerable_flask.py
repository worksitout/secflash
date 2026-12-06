"""Sample for own-py-csrf-off (Flask-WTF): the automatic check is switched off and nothing
in the app runs it by hand."""
from flask import Flask
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)
app.config["WTF_CSRF_CHECK_DEFAULT"] = False  # expect: own-py-csrf-off
