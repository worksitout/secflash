# Fixture for the code pattern scan (not real code): a password in the code, debug mode on and
# templates that don't escape. Uses: flask, jinja2. Used by: tests/test_code_patterns.py.
import random

import jinja2
from flask import Flask

app = Flask(__name__)
DB_PASSWORD = "correct-horse-battery"
env = jinja2.Environment(autoescape=False)


def token() -> int:
    return random.randint(0, 9)  # dropped: Bandit's B311 is too noisy


if __name__ == "__main__":
    app.run(debug=True)
