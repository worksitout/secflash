"""The second look at Bandit and gosec hits (worker.jobs.code_patterns.refine): what one file
shows to be harmless is dropped or lowered, and the dangerous twin next to it stays. Each source
marks its lines with the rule the tool reported there and what must become of it: KEEP, DROP or
OPTION (renamed to the "-option" rule, info). No tool is run: the hits are made from the marks.
The shapes are minimal copies of what a hand review of five open-source repos found.

Uses: worker.jobs.code_patterns.refine. Used by: pytest.
"""

import re
from pathlib import Path

from worker.jobs.code_patterns.refine import refine
from worker.jobs.code_patterns.refine_go import GoFile
from worker.jobs.code_patterns.tools import Hit

MARK = re.compile(r"(?:#|//|--) ([BG]\d+) (KEEP|DROP|OPTION)")

PYTHON = """\
import hashlib
import subprocess

import requests
from django.conf import settings
from django.utils.html import escape
from django.utils.safestring import mark_safe

TABLE = "checks"


def reset(user, ctx, request):
    user.profile.token = ""  # B105 DROP
    ctx["email_password_status"] = "success"  # B105 DROP
    if settings.SECRET_KEY == "---":  # B105 DROP
        pass
    token_type = "Bearer"  # B105 DROP
    password = "hunter2"  # B105 KEEP
    admin_password = "admin"  # B105 KEEP
    return token_type, password, admin_password


def support_email():
    return mark_safe("".join(f"&#{ord(c)};" for c in settings.SUPPORT_EMAIL))  # B308 DROP


def spaced(s):
    escaped = str(escape(s))
    for fragment in (".", "://"):
        escaped = escaped.replace(fragment, f"<span>{fragment}</span>")
    return mark_safe(escaped)  # B703 DROP


def warning():
    return mark_safe("<div>Running in debug mode.</div>")  # B308 DROP


def sort_url(request, sort):
    q = request.GET.copy()
    q["sort"] = sort
    return mark_safe("?" + q.urlencode())  # B308 DROP


def bio(user, request):
    html = "<p>" + user.bio + "</p>"
    first = mark_safe(html)  # B703 KEEP
    return first + mark_safe(request.GET["note"])  # B308 KEEP


def notify(channel, name):
    if not settings.SHELL_ENABLED:
        raise RuntimeError("Shell commands are not enabled")
    return subprocess.call(channel.cmd, shell=True)  # B602 OPTION


def clean(name):
    subprocess.call("rm -rf /tmp/cache", shell=True)  # B602 DROP
    return subprocess.call("rm -rf /tmp/" + name, shell=True)  # B602 KEEP


def fetch(url, feed):
    if feed.ignore_tls_errors:
        return requests.get(url, verify=False)  # B501 OPTION
    return requests.get(url, verify=False)  # B501 KEEP


def rows(cursor, ids, name):
    marks = ",".join(["%s"] * len(ids))
    cursor.execute("SELECT * FROM %s WHERE id IN (%s)" % (TABLE, marks), ids)  # B608 DROP
    cursor.execute(f"SELECT * FROM {TABLE} LIMIT {int(name)}")  # B608 DROP
    cursor.execute("SELECT * FROM checks WHERE name = '%s'" % name)  # B608 KEEP
    cursor.execute(f"SELECT * FROM checks WHERE name = '{name}'")  # B608 KEEP


def etag(body):
    return hashlib.md5(body).hexdigest()  # B324 DROP


def login_bucket(email):
    return hashlib.sha1(email.encode()).hexdigest()  # B324 KEEP
"""

NTLM_PY = """\
import hashlib


def nt_hash(password):
    return hashlib.new("md4", password.encode("utf-16le")).digest()  # B324 DROP
"""

GO = """\
package storage

import (
\t"crypto/hmac"
\t"crypto/md5"
\t"crypto/sha1"
\t"crypto/tls"
\t"fmt"
\t"strconv"
\t"strings"

\t"github.com/lib/pq"
)

type builder struct {
\tconditions []string
\targs       []any
\tlimit      int
\torder      string
\ttable      string
}

func newBuilder(order string) *builder {
\treturn &builder{
\t\torder: pq.QuoteIdentifier(order),
\t}
}

func (b *builder) withStatus(status string) {
\tb.conditions = append(b.conditions, "e.status = $"+strconv.Itoa(len(b.args)+1))
\tb.conditions = append(b.conditions,
\t\tfmt.Sprintf("e.id = ANY($%d)", len(b.args)+1),
\t)
\tb.args = append(b.args, status)
}

func (b *builder) condition() string {
\treturn strings.Join(b.conditions, " AND ")
}

func (b *builder) sorting() string {
\tvar parts string
\tif b.limit > 0 {
\t\tparts += " LIMIT " + strconv.Itoa(b.limit)
\t}
\treturn parts
}

func (b *builder) fetch(withCount bool) string {
\tcountColumn := ""
\tif withCount {
\t\tcountColumn = "count(*) OVER(),"
\t}
\tquery := ` -- G202 DROP (the mark is SQL text here: gosec names the line the query starts on)
\t\tSELECT
\t\t\t` + countColumn + `
\t\t\te.id
\t\tFROM entries e
\t\tWHERE ` + b.condition() + " " + b.sorting()
\tquery += " LIMIT " + strconv.Itoa(b.limit) // G202 DROP
\treturn query
}

func (b *builder) page() string {
\tcte := `SELECT lag(e.id) over (order by e.%[1]s asc) FROM entries e WHERE %[2]s AND %[3]s`
\tsub := strings.Join(b.conditions, " AND ")
\tlast := "e.id = $" + strconv.Itoa(len(b.args)+1)
\treturn fmt.Sprintf(cte, b.order, sub, last) // G201 DROP
}

func (b *builder) byName(name string, sort string) string {
\tquery := "SELECT id FROM entries WHERE name = '" + name + "'" // G202 KEEP
\tquery += " ORDER BY " + sort // G202 KEEP
\tquery += fmt.Sprintf(" AND feed = '%s'", name) // G201 KEEP
\treturn query + fmt.Sprintf(" FROM %s", b.table) // G201 KEEP
}

func transport(r *request) *tls.Config {
\tif r.ignoreTLSErrors {
\t\treturn &tls.Config{
\t\t\tInsecureSkipVerify: true, // G402 OPTION
\t\t}
\t}
\treturn &tls.Config{InsecureSkipVerify: true} // G402 KEEP
}

func sign(key, data []byte) []byte {
\tmac := hmac.New(sha1.New, key) // G401 DROP
\tmac.Write(data)
\treturn mac.Sum(nil)
}

func token(user, password string) string {
\treturn fmt.Sprintf("%x", md5.Sum([]byte(user+":"+password))) // G401 KEEP
}
"""


def _check(tmp_path: Path, tool: str, files: dict[str, str]) -> None:
    hits: list[Hit] = []
    want: dict[tuple[str, int], str | None] = {}
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
        for n, line in enumerate(text.splitlines(), 1):
            for rule, fate in MARK.findall(line):
                hits.append(Hit(tool, rule, rel, n, "HIGH", "HIGH"))
                want[rel, n] = {"KEEP": rule, "DROP": None, "OPTION": f"{rule}-option"}[fate]
    got: dict[tuple[str, int], str | None] = dict.fromkeys(want)
    got |= {(h.file, h.line): h.rule for h in refine(tmp_path, hits)}
    wrong = {k: (got[k], v) for k, v in want.items() if got[k] != v}
    assert not wrong, f"(file, line): (got, wanted) {wrong}"


def test_python_hits_dropped_lowered_and_kept(tmp_path: Path) -> None:
    _check(tmp_path, "bandit", {"app/views.py": PYTHON, "app/ntlm.py": NTLM_PY})
    assert len(MARK.findall(PYTHON)) == 23


# Words that only name a password, a token or a secret, against values that could be one.
WORDS_PY = """\
import enum
import hashlib
from enum import Enum


class AccountError(Enum):
    WRONG_PASSWORD = "wrong_password"  # B105 DROP
    PASSWORD_TOO_WEAK = "password_too_weak"  # B105 DROP
    API_EXPIRED_TOKEN = "expired_token"  # B105 DROP
    PASSWORD = "password"  # B105 DROP
    ADMIN_PASSWORD = "admin"  # B105 KEEP


class Grant(enum.StrEnum):
    TOKEN = "token"  # B105 DROP


class Defaults:
    PASSWORD = "password"  # B105 KEEP


STAFF_PASSWORD_CHANGE = "staff_password_change"  # B105 DROP
STAFF_PASSWORD_EVENT = "staff-password-change"  # B105 DROP
STAFF_PASSWORD = "correct-horse"  # B105 KEEP
NEW_PASSWORD_WANTED = "newPasswordWanted"  # B105 DROP
PASSWORD_MAIL = "new_password.html"  # B105 DROP
PASSWORD_MAIL_SUBJECT = "Pick a new password"  # B105 DROP
TOKEN_GONE = "That token is no longer valid."  # B105 DROP
RESET_TOKEN_MAKER = "app.auth.tokens.ResetTokenMaker"  # B105 DROP
TOKEN_FILE = "/run/secrets/api_token"  # B105 DROP
TOKEN_ENDPOINT = "https://login.example.com/oauth/token"  # B105 DROP
AUTH_TOKEN = "Bearer {}"  # B105 DROP
RESET_TOKEN = "%(token)s"  # B105 DROP
DB_PASSWORD = "${DB_PASSWORD}"  # B105 DROP
API_SECRET = "<secret>"  # B105 DROP
password = "password"  # B105 KEEP
db_password = "changeme"  # B105 KEEP
root_password = "my_password"  # B105 KEEP
pwd = "admin123"  # B105 KEEP
SECRET = "a8f3c1d09b7e42f6a8f3c1d09b7e42f6"  # B105 KEEP
SIGNED_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpM"  # B105 KEEP
STORE_PASSWORD = "redis://:hunter2@cache.example.com:6379/0"  # B105 KEEP
PASSWORD_SALT = "pa$sword1"  # B105 KEEP
BASIC_TOKEN = "dXNlcjpwYXNz/d29yZA=="  # B105 KEEP


def pay(order, charge, connect, accounts, hasher):
    payment = charge(
        method="manual",
        card_token="",  # B106 DROP
        total=order.total,
    )
    accounts.filter(password="").update(password=hasher(None))  # B106 DROP
    connect(token_type="Bearer", timeout=3)  # B106 DROP
    connect(user="admin", password="hunter2")  # B106 KEEP
    connect(token="", password="admin")  # B106 KEEP
    return payment


def login(user, password="", token_type="access_token"):  # B107 DROP
    return user, password, token_type


def connect(host, *, password="admin"):  # B107 KEEP
    return host, password


def text_fingerprint(text):
    return hashlib.md5(text.encode()).hexdigest()  # B324 KEEP
"""


def test_words_that_only_name_a_password_are_dropped_real_ones_kept(tmp_path: Path) -> None:
    _check(tmp_path, "bandit", {"app/codes.py": WORDS_PY})
    assert len(MARK.findall(WORDS_PY)) == 38


def test_go_hits_dropped_lowered_and_kept(tmp_path: Path) -> None:
    _check(tmp_path, "gosec", {"internal/storage/builder.go": GO})
    assert len(MARK.findall(GO)) == 11


def test_what_cannot_be_read_stays_as_the_tool_said(tmp_path: Path) -> None:
    (tmp_path / "bad.py").write_text("def broken(:\n", encoding="utf-8")
    hits = [
        Hit("bandit", "B105", "bad.py", 1, "LOW", "MEDIUM"),  # doesn't parse
        Hit("bandit", "B608", "gone.py", 3, "MEDIUM", "MEDIUM"),  # no such file
        Hit("gosec", "G202", "gone.go", 9, "MEDIUM", "HIGH"),
        Hit("gosec", "G202", "bad.py", 99, "MEDIUM", "HIGH"),  # no such line
        Hit("eslint", "sf/sql-concat", "a.js", 1),  # not ours to judge
    ]
    kept = refine(tmp_path, hits)
    assert len(kept) == len(hits) and all(h in kept for h in hits)


# A dict literal in an answer: Bandit reads its keys as names (VAmPI's {"Password": "Updated."}).
DICT_PY = """\
def changed(user):
    answer = {
        "status": "success",
        "Password": "Updated.",  # B105 DROP
    }
    login = {"user": "admin", "password": "hunter2"}  # B105 KEEP
    seeded = {
        "password": "correct-horse",  # B105 KEEP
    }
    return answer, login, seeded
"""


def test_a_status_message_in_a_dict_is_no_password(tmp_path: Path) -> None:
    _check(tmp_path, "bandit", {"api/users.py": DICT_PY})


def test_go_text_inside_strings_and_comments_is_not_code() -> None:
    src = GoFile('x := "a + b" // c + d\ny := `e\n+ f` + g /* h + i */\n')
    comment, block = " " * len("// c + d"), " " * len("/* h + i */")
    assert src.masked == f'x := "SSSSS" {comment}\ny := `S\nSSS` + g {block}\n'
