"""Sample for own-py-cookie-key and own-py-jwt-secret: the secret that signs session cookies,
and the one that signs tokens, are short words written in the code."""
from flask import Flask

app = Flask(__name__)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = "changeme"  # expect: own-py-cookie-key
app.config['JWT_SECRET_KEY'] = 'topsecret'  # expect: own-py-jwt-secret

admin = Flask("admin")
admin.secret_key = "admin-secret"  # expect: own-py-cookie-key
