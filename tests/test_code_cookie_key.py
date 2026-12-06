"""Tests for where a secret written in the code is filed: the key that signs session cookies
(Flask's and Django's SECRET_KEY, express-session, cookie-session, cookie-parser) is a key in
the code (SF-SEC-709) with a fix that says to move and replace it; a secret named for tokens, or
the framework's secret when some file signs tokens with it, stays a sign-in token weakness, and
so do the real token checks (signature off, "none", a short token secret).

Uses: worker.jobs.code_patterns (own, tools, to_findings), core.codes. Used by: pytest.
"""

from pathlib import Path

from core.codes import resolve
from worker.jobs import code_patterns as cp
from worker.jobs.code_patterns import own, tools
from worker.jobs.code_patterns.rules import CATEGORIES, OWN

REPO, SHA = "me/shop", "abc123def4567890"
FLASK = 'from flask import Flask\n\napp = Flask(__name__)\napp.config["SECRET_KEY"] = "kekse"\n'


def _rules(rel: str, text: str) -> list[tuple[str, int]]:
    return [(f.rule, f.line) for f in own.check_text(rel, text)]


def _repo(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, str, int]]:
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    res = tools.run_own(tmp_path, sorted(files))
    return sorted((h.file, h.rule, h.line) for h in res.hits)


def test_a_session_secret_is_a_key_in_the_code() -> None:
    assert _rules("app.py", FLASK) == [("own-py-cookie-key", 4)]
    django = 'DEBUG = False\nSECRET_KEY = "django-insecure"\n'
    assert _rules("shop/settings.py", django) == [("own-py-cookie-key", 2)]
    express = (
        "const cookieParser = require('cookie-parser')\n"
        "const session = require('express-session')\n"
        "app.use(cookieParser('kekse'))\n"
        "app.use(session({ secret: 'keyboard cat' }))\n"
    )
    assert sorted(_rules("server.js", express)) == [
        ("own-js-cookie-key", 3),
        ("own-js-cookie-key", 4),
    ]
    for lang in ("py", "js", "rs"):
        rule = OWN[f"own-{lang}-cookie-key"]
        assert rule.category == "password" and "cookies" in rule.what
    assert resolve("code.pattern.password").code == "SF-SEC-709"


def test_the_finding_says_to_move_and_replace_the_key() -> None:
    hits = [tools.Hit("sfrules", "own-py-cookie-key", "app.py", 4)]
    (found,) = cp.to_findings(hits, REPO, SHA)[0]
    assert found.check_id == "code.pattern.password"
    assert found.title == "Password written in the code in app.py:4"
    assert "Key that signs or encrypts cookies written in the code" in found.summary
    assert found.fix.startswith(CATEGORIES["password"].fix)
    assert (
        "environment variable" in found.fix and "replace it with a new long random one" in found.fix
    )
    # A password from another tool in the same file keeps the category's fix alone.
    (other,) = cp.to_findings([tools.Hit("bandit", "B105", "db.py", 3, "LOW", "HIGH")], REPO, SHA)[
        0
    ]
    assert other.fix == CATEGORIES["password"].fix


def test_secrets_made_for_tokens_stay_token_weaknesses() -> None:
    text = (
        "from flask import Flask\napp = Flask(__name__)\n"
        "app.config['JWT_SECRET_KEY'] = 'topsecret'\n"
        "JWT_SECRET = 'short'\n"
    )
    assert _rules("app.py", text) == [("own-py-jwt-secret", 3), ("own-py-jwt-secret", 4)]
    tokens = (
        "import jwt\n\n"
        "def read(token):\n"
        "    return jwt.decode(token, 's3cret', options={'verify_signature': False})\n"
    )
    assert {rule for rule, _ in _rules("auth.py", tokens)} == {
        "own-py-jwt-noverify",
        "own-py-jwt-secret",
    }
    js = "const jwt = require('jsonwebtoken')\njwt.sign(user, 'short-secret')\n"
    assert _rules("auth.js", js) == [("own-js-jwt-secret", 2)]


def test_the_framework_secret_that_signs_tokens_stays_a_token_secret(tmp_path: Path) -> None:
    """VAmPI's shape: config.py sets SECRET_KEY, a model in another file signs tokens with it."""
    model = (
        "import jwt\nfrom config import app\n\n"
        "def token(user):\n"
        "    return jwt.encode({'sub': user}, app.config.get('SECRET_KEY'), algorithm='HS256')\n"
    )
    found = _repo(tmp_path, {"config.py": FLASK, "models/user.py": model})
    assert found == [("config.py", "own-py-jwt-secret", 4)]


def test_without_a_token_signed_with_it_the_secret_is_a_cookie_key(tmp_path: Path) -> None:
    other = (
        "import jwt\n\n"
        "def token(user, key):\n"
        "    return jwt.encode({'sub': user}, key, algorithm='HS256')\n"
    )
    found = _repo(tmp_path, {"config.py": FLASK, "models/user.py": other})
    assert found == [("config.py", "own-py-cookie-key", 4)]
    # No note of the second pass ever reaches the findings.
    assert all(not rule.endswith("?") for _, rule, _ in found)


SALEOR_PEEK = """import jwt

def is_saleor_token(token):
    try:
        payload = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return False
    owner = payload.get("owner")
    return owner == "saleor"

def jwt_decode(token):
    return jwt.decode(token, KEY, algorithms=["RS256"])
"""


def test_a_peek_that_picks_how_to_check_the_token_is_not_a_finding() -> None:
    """Saleor's is_saleor_token: read unchecked only to see who issued it, answering yes or no;
    the real check is in another module (alone), or in the same file. The twins stay: the payload
    handed back or passed on, or one of its claims returned as the user."""
    alone = SALEOR_PEEK.split("def jwt_decode")[0]
    assert _rules("saleor/core/jwt.py", alone) == []
    assert _rules("saleor/core/jwt.py", SALEOR_PEEK) == []
    handed = SALEOR_PEEK.replace('    owner = payload.get("owner")\n', "    return payload\n")
    assert ("own-py-jwt-noverify", 5) in _rules("auth.py", handed)
    passed = SALEOR_PEEK.replace('owner = payload.get("owner")', "owner = login(payload)")
    assert ("own-py-jwt-noverify", 5) in _rules("auth.py", passed)
    claim = alone.replace('owner = payload.get("owner")', 'user = payload.get("sub")')
    claim = claim.replace('return owner == "saleor"', "return user")
    assert ("own-py-jwt-noverify", 5) in _rules("auth.py", claim)
    subscript = alone.replace(
        '    owner = payload.get("owner")\n    return owner == "saleor"\n',
        '    return payload["sub"]\n',
    )
    assert ("own-py-jwt-noverify", 5) in _rules("auth.py", subscript)
