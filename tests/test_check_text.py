"""Tests for the "check as you write" text checker (worker.jobs.check_text, MCP tool check_file):
each language's own rules fire on a small bad file and stay quiet on its careful twin (the own-rule,
Supabase SQL and mobile samples the code scan's tests use), the readers that ran are named, a key
in the text comes back masked and never whole, oversize, binary and badly named input is refused,
a path outside an app's code scope is told apart, nothing is written to disk or logged, and the
payment webhook rule says what the code scan's route rules say on the same file. Pure:
needs no database and no tool installed.
Uses: worker.jobs.check_text, tests/fixtures (code_patterns/own, code_rules, code_mobile).
Used by: pytest.
"""

import logging
import os
from pathlib import Path

import pytest

from worker.jobs import check_text as ct

FIX = Path(__file__).parent / "fixtures"
OWN = FIX / "code_patterns" / "own"
# (bad sample, careful sample, the path it is sent as, the code the bad one must raise)
PAIRS = [
    ("js/code_vulnerable.js", "js/code_safe.js", "src/run.js", "SF-SEC-705"),
    ("js/redirect_vulnerable_express.ts", "js/redirect_safe.js", "src/go.ts", "SF-SEC-742"),
    ("python/template_vulnerable.py", "python/template_safe.py", "app/views.py", "SF-SEC-735"),
    ("python/xxe_vulnerable.py", "python/xxe_safe.py", "app/feed.py", "SF-SEC-736"),
    ("ruby/csrf_vulnerable.rb", "ruby/csrf_safe.rb", "app/controllers/a.rb", "SF-SEC-739"),
    ("php/xxe_vulnerable.php", "php/xxe_safe.php", "src/Feed.php", "SF-SEC-736"),
    ("java/sql_vulnerable_spring.java", "java/sql_safe.java", "src/Repo.java", "SF-SEC-704"),
    ("csharp/sql_vulnerable.cs", "csharp/sql_safe.cs", "Shop/Repo.cs", "SF-SEC-704"),
    ("rust/tls_vulnerable.rs", "rust/tls_safe.rs", "src/client.rs", "SF-SEC-708"),
]
# A real-looking key, split so no scanner of this repo takes the test file for a leak.
KEY = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def _codes(result: ct.FileCheck) -> set[str]:
    return {f["code"] for f in result.findings}


@pytest.mark.parametrize(("bad", "good", "path", "code"), PAIRS)
def test_each_language_fires_on_the_bad_file_and_stays_quiet_on_the_careful_one(
    bad: str, good: str, path: str, code: str
) -> None:
    found = ct.check(path, (OWN / bad).read_text(encoding="utf-8"))
    assert ct.OWN in found.checked_by and ct.KEYS in found.checked_by
    assert code in _codes(found), (bad, found.findings)
    clean = ct.check(path, (OWN / good).read_text(encoding="utf-8"))
    assert code not in _codes(clean), (good, clean.findings)


def test_a_finding_has_the_fields_the_tool_promises() -> None:
    found = ct.check("src/run.js", (OWN / "js" / "code_vulnerable.js").read_text(encoding="utf-8"))
    row = found.findings[0]
    assert set(row) == {"line", "code", "category", "severity", "what", "fix", "confidence"}
    assert row["line"] >= 1 and row["code"].startswith("SF-SEC-")
    assert row["severity"] in ("critical", "medium", "info")
    assert row["confidence"] in ("proven", "strong", "plausible", "weak")
    assert row["what"] and row["fix"] and row["category"]
    assert found.language == "js"


def test_supabase_sql_android_and_ios_rules_run_where_the_path_fits() -> None:
    leaky = FIX / "code_rules" / "leaky" / "supabase" / "migrations" / "20240101000000_init.sql"
    careful = FIX / "code_rules" / "careful" / "supabase" / "migrations" / "20240101000000_init.sql"
    sql_path = "supabase/migrations/20240101000000_init.sql"
    found = ct.check(sql_path, leaky.read_text(encoding="utf-8"))
    assert ct.SQL in found.checked_by and "SF-SEC-721" in _codes(found)
    assert "SF-SEC-721" not in _codes(ct.check(sql_path, careful.read_text(encoding="utf-8")))

    notes = FIX / "code_mobile" / "android_leaky" / "app" / "src" / "main" / "java"
    rel = "app/src/main/java/com/example/vault/NotesDb.java"
    text = (notes / "com" / "example" / "vault" / "NotesDb.java").read_text(encoding="utf-8")
    android = ct.check(rel, text)
    assert ct.ANDROID in android.checked_by and android.findings
    # The same file outside an Android app's source folder gets the server rules only.
    assert ct.ANDROID not in ct.check("server/NotesDb.java", text).checked_by

    store = FIX / "code_mobile" / "ios_leaky" / "Notebook" / "AccountStore.swift"
    ios = ct.check("Notebook/AccountStore.swift", store.read_text(encoding="utf-8"))
    assert ct.IOS in ios.checked_by and ios.findings and ios.language == "swift"


def test_a_key_comes_back_masked_and_never_whole() -> None:
    text = f'import os\n\nGITHUB = "{KEY}"\n'
    found = ct.check("app/settings.py", text)
    keys = [f for f in found.findings if f["code"] == "SF-SEC-702"]
    assert keys and keys[0]["line"] == 3 and keys[0]["severity"] == "critical"
    assert KEY not in repr(found)
    assert KEY[:4] in keys[0]["what"] and KEY[-4:] in keys[0]["what"]
    fixed = ct.check("app/settings.py", 'import os\n\nGITHUB = os.environ["GITHUB_TOKEN"]\n')
    assert not [f for f in fixed.findings if f["code"] == "SF-SEC-702"]


def test_a_public_or_placeholder_key_is_no_finding() -> None:
    text = (
        'const k = "pk_live_' + "51HxQz2eZvKYlo2C0aBcDeFgHiJkLmNo" + '"\nconst t = "YOUR_API_KEY"\n'
    )
    assert not [f for f in ct.check("src/pay.ts", text).findings if f["code"] == "SF-SEC-702"]


def test_oversize_binary_and_badly_named_input_is_refused() -> None:
    with pytest.raises(ct.Refused, match="at most 512,000"):
        ct.check("src/a.js", "a" * (ct.MAX_BYTES + 1))
    with pytest.raises(ct.Refused, match="at most 512,000"):
        ct.check("src/a.js", "é" * (ct.MAX_BYTES // 2 + 1))  # counted in bytes, not characters
    with pytest.raises(ct.Refused, match="text file"):
        ct.check("src/a.js", "abc\x00def")
    for path in ("", "  ", "a\x00b", "x" * (ct.MAX_PATH + 1), "src/\nlogin.ts"):
        with pytest.raises(ct.Refused):
            ct.check(path, "x = 1\n")
    assert ct.clean_path(".\\src\\app.py") == "src/app.py"
    assert ct.clean_path("/src/app.py") == "src/app.py"


def test_a_file_no_rule_reads_is_still_checked_for_keys() -> None:
    found = ct.check("notes/README.md", "Nothing here.\n")
    assert found.checked_by == [ct.KEYS] and found.findings == [] and found.language == "text"
    go = ct.check("cmd/main.go", "package main\n")
    assert go.checked_by == [ct.KEYS]


def test_minified_files_are_left_to_the_code_scan() -> None:
    blob = "eval(req.query.code);" * 400  # one long line, as a bundle is
    assert ct.OWN not in ct.check("public/app.js", blob).checked_by


def test_scope_follows_the_apps_code_scope() -> None:
    assert ct.in_scope("src/app.py", [], ["node_modules", "tests"])
    assert not ct.in_scope("tests/test_app.py", [], ["node_modules", "tests"])
    assert not ct.in_scope("src/app.py", ["web"], [])
    assert not ct.in_scope(".devcontainer/setup.py", [], [])  # development files, as the scan


def test_the_time_limit_is_kept() -> None:
    with pytest.raises(ct.TooSlow):
        ct.check("src/run.js", (OWN / "js" / "code_vulnerable.js").read_text(), time_limit=-1)


def test_nothing_is_written_or_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("TEMP", str(tmp_path))
    monkeypatch.setenv("TMP", str(tmp_path))
    marker = "MARKER_" + "7f3a9c"
    text = (OWN / "js" / "code_vulnerable.js").read_text(encoding="utf-8")
    text += f'\n// {marker}\nconst token = "{KEY}"\n'
    caplog.set_level(logging.DEBUG)
    for path in ("src/run.js", "supabase/x.sql", "app/src/main/java/A.java", "A.swift", ".env"):
        ct.check(path, text)
    assert os.listdir(tmp_path) == []
    logged = caplog.text
    assert marker not in logged and KEY not in logged


WEBHOOKS = [
    # (path, text, whether the code scan flags SF-SEC-726 on it)
    (
        "app/api/webhooks/stripe/route.ts",
        "import Stripe from 'stripe'\n"
        "export async function POST(r) { return ok(await r.json()) }\n",
        True,
    ),
    (
        "app/api/lemon/route.ts",
        "// Lemon Squeezy\nexport async function POST(r) { const e = await r.json(); "
        "if (e.meta.event_name === 'order_created') grant(e) }\n",
        True,
    ),
    (
        "app/api/webhooks/stripe/route.ts",
        "import Stripe from 'stripe'\n"
        "export async function POST(r) { stripe.webhooks.constructEvent(b, s, k) }\n",
        False,
    ),
    (
        "webhook.py",
        "from fastapi import APIRouter\nimport stripe\nrouter = APIRouter()\n\n"
        "@router.post('/webhook')\nasync def hook(request):\n"
        "    event = stripe.Webhook.construct_event(p, h, s)\n",
        False,
    ),
    ("app/api/webhooks/github/route.ts", "export async function POST(r) { return ok() }\n", False),
]


@pytest.mark.parametrize(("path", "text", "flagged"), WEBHOOKS)
def test_the_payment_webhook_rule_matches_the_code_scan(
    path: str, text: str, flagged: bool, tmp_path: Path
) -> None:
    from worker.jobs import code_rules

    found = ct.check(path, text)
    assert ct.WEBHOOKS in found.checked_by
    assert ("SF-SEC-726" in _codes(found)) is flagged
    # The code scan's route rules on the same file alone say the same.
    (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / path).write_text(text, encoding="utf-8")
    scan = code_rules.scan(tmp_path, "o/r", "0" * 40, [], [])
    full = {f.severity for f in scan.findings if f.check_id == "code.rule.webhook_unsigned"}
    mine = {f["severity"] for f in found.findings if f["code"] == "SF-SEC-726"}
    assert mine == (full - {"ok"})


def test_the_login_check_rule_is_left_to_the_code_scan() -> None:
    # A route with a paid call and no login check: SF-SEC-725 needs the whole repo (a middleware
    # in another file can cover it), so the one-file check doesn't report it.
    text = (
        "import OpenAI from 'openai'\nconst openai = new OpenAI()\n"
        "export async function POST(req) {\n  const r = await openai.chat.completions.create({})\n"
        "  return Response.json(r)\n}\n"
    )
    assert "SF-SEC-725" not in _codes(ct.check("app/api/chat/route.ts", text))
