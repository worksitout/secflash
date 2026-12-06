"""Code a repo holds that never runs as part of the app, told apart from look-alikes that do:
answer options of a coding quiz (numbered copies of one file that differ in a few lines, or a
folder named for samples and exercises) are marked as helper code, so they are one step lower,
Weak and never critical, and still listed; a packed script or an icon font's helper among the
static files is a copied library and not read; a setup script that creates the whole database
never rises to critical. Real code with similar names keeps its full rating.

Uses: worker.jobs.code_patterns (helpers, files, to_findings, rating), worker.jobs.code_scope,
core.confidence. Used by: pytest.
"""

from pathlib import Path

import pytest

from core.confidence import WEAK, assess
from core.findings import Severity
from worker.jobs import code_patterns as cp
from worker.jobs import code_scope
from worker.jobs.code_patterns.files import vendored
from worker.jobs.code_patterns.flow import SINK, SOURCE, Flow
from worker.jobs.code_patterns.helpers import copies, helper_place, setup_script
from worker.jobs.code_patterns.tools import Hit

REPO, SHA = "me/shop", "abc123def4567890"
LOGIN = """\
export function login () {
  return (req, res) => {
    const email = req.body.email
    const password = hash(req.body.password)
    models.sequelize.query(`SELECT * FROM Users WHERE email = '${email}' AND pw = '${password}'`)
      .then((user) => res.json(user))
  }
}
"""
# The fixed option: one line differs.
LOGIN_FIXED = LOGIN.replace(
    "query(`SELECT * FROM Users WHERE email = '${email}' AND pw = '${password}'`)",
    "query('SELECT * FROM Users WHERE email = ? AND pw = ?', { replacements: [email, password] })",
)
STEP_1 = "export function first (form) {\n  return form.name.trim()\n}\n"
STEP_2 = (
    "import { db } from './db'\n\nexport async function second (req) {\n"
    "  const rows = await db.query('SELECT * FROM plans WHERE id = ' + req.query.plan)\n"
    "  return rows.map((r) => r.price)\n}\n"
)


def _write(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    return root


def _traced(rule: str, file: str) -> Hit:
    return Hit("opengrep", rule, file, 5, flow=Flow(((SOURCE, file, 3), (SINK, file, 5))))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return _write(
        tmp_path / "repo",
        {
            "data/static/codefixes/loginChallenge_1.ts": LOGIN,
            "data/static/codefixes/loginChallenge_2.ts": LOGIN.replace("email = '", "mail = '"),
            "data/static/codefixes/loginChallenge_3_correct.ts": LOGIN_FIXED,
            "quiz/answers/login_1.ts": LOGIN,
            "quiz/answers/login_2_correct.ts": LOGIN_FIXED,
            "src/wizard/step_1.ts": STEP_1,
            "src/wizard/step_2.ts": STEP_2,
            "src/challenges/login.ts": LOGIN,
            "routes/login.ts": "import { login } from '../src/challenges/login'\n" + LOGIN,
            "static/js/app.js": "document.querySelector('#out').innerHTML = location.hash\n",
            "lib/snippets/format.ts": STEP_1,
        },
    )


def test_numbered_near_copies_are_answer_options(repo: Path) -> None:
    assert copies(repo, "quiz/answers/login_1.ts")
    assert copies(repo, "quiz/answers/login_2_correct.ts")
    assert helper_place(repo, "quiz/answers/login_1.ts") == ("quiz/answers", "copies")
    # Numbered files that are different code are the app's own.
    assert not copies(repo, "src/wizard/step_2.ts")
    assert helper_place(repo, "src/wizard/step_2.ts") is None


def test_a_folder_of_samples_or_exercises_is_read_not_run(repo: Path) -> None:
    assert helper_place(repo, "data/static/codefixes/loginChallenge_1.ts") == (
        "data/static/codefixes",
        "samples",
    )
    assert helper_place(repo, "lib/snippets/format.ts") == ("lib/snippets", "samples")


def test_look_alikes_that_run_stay_full(repo: Path) -> None:
    # A challenges folder the app's routes import, and the app's own front end in static/.
    assert helper_place(repo, "src/challenges/login.ts") is None
    assert helper_place(repo, "routes/login.ts") is None
    assert helper_place(repo, "static/js/app.js") is None
    assert not vendored(
        b"document.querySelector('#out').innerHTML = location.hash\n", "static/js/app.js"
    )


def test_answer_options_are_lower_weak_never_critical_and_listed_last(repo: Path) -> None:
    hits = [
        _traced("sf-js-sql", "data/static/codefixes/loginChallenge_1.ts"),
        _traced("sf-js-sql", "quiz/answers/login_1.ts"),
        _traced("sf-js-sql", "src/wizard/step_2.ts"),
        _traced("sf-js-sql", "src/challenges/login.ts"),
    ]
    found, _, _ = cp.to_findings(hits, REPO, SHA, repo)
    assert cp.rating.settle(found) == 2
    rated = {f.evidence["file"]: f for f in code_scope.by_place(found, [])}
    for file in ("data/static/codefixes/loginChallenge_1.ts", "quiz/answers/login_1.ts"):
        f = rated[file]
        assert f.severity == Severity.info, file
        assert "we couldn't tell whether it runs in production" in (f.summary or "")
        got = assess(f.check_id, f.severity, f.evidence)
        assert got.level == WEAK and file in got.reason
    for file in ("src/wizard/step_2.ts", "src/challenges/login.ts"):
        assert rated[file].severity == Severity.critical, file
    # The app's own code comes first on the list.
    assert [f.evidence["file"] for f in found][:2] == [
        "src/challenges/login.ts",
        "src/wizard/step_2.ts",
    ]


def test_a_packed_script_or_a_font_kit_helper_in_static_files_is_a_library() -> None:
    packed = (b"(function(){var a=1;" + b"x" * 500 + b"}\n") * 8 + b"y" * 1000
    head = packed[:4096]
    assert vendored(head, "app/static/loader.js")
    # The same text outside the static files is the app's to judge (minified() skips it if packed
    # to one line).
    assert not vendored(head, "app/loader.js")
    hand = b"function add (a, b) {\n  return a + b\n}\n" * 120
    assert not vendored(hand[:4096], "app/static/add.js")
    small = b"window.onload = function () { el.innerHTML = '&#xe000;' }\n"
    assert vendored(small, "app/assets/images/fonts/lte-ie7.js")
    assert not vendored(small, "app/assets/javascripts/fonts.js")


def test_a_setup_script_never_rises(tmp_path: Path) -> None:
    root = _write(
        tmp_path,
        {
            "dvwa/includes/DBMS/PGSQL.php": '<?php\n$q = "DROP DATABASE IF EXISTS x;";\n'
            "pg_query(\"INSERT INTO users VALUES ('\" . $_SERVER['PHP_SELF'] . \"')\");\n",
            "app/users.php": "<?php\nmysqli_query($db, 'SELECT * FROM t WHERE id='.$_GET['id']);\n",
        },
    )
    assert setup_script(root, "dvwa/includes/DBMS/PGSQL.php")
    assert not setup_script(root, "app/users.php")
    hits = [
        _traced("sf-php-sql", "dvwa/includes/DBMS/PGSQL.php"),
        _traced("sf-php-sql", "app/users.php"),
    ]
    found, _, _ = cp.to_findings(hits, REPO, SHA, root)
    by_file = {f.evidence["file"]: f for f in found}
    setup = by_file["dvwa/includes/DBMS/PGSQL.php"]
    assert setup.severity == Severity.medium and setup.evidence["setup_script"] is True
    assert by_file["app/users.php"].severity == Severity.critical
