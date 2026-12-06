"""Tests for the hosting config readers in the code scan: vercel.json, netlify.toml,
wrangler.toml, fly.toml and render.yaml. Each check on a risky and a clean file: a header that
lets any site read responses, a key written in as a value (and a reference to a stored secret
left alone), a Fly service that doesn't force https, a Render database open to every address;
which security headers a file sets (a fact, never a finding); that no key value is stored; and
that a file that can't be read closes nothing. Keys are put together at run time so no key-shaped
text sits in this repo.

Uses: worker.jobs.cloud_setup, core.codes, core.findings. Used by: pytest.
"""

import json
from pathlib import Path

import pytest

from core.codes import resolve
from core.findings import Severity
from worker.jobs import cloud_setup
from worker.jobs.cloud_setup import hosting

REPO, SHA = "me/shop", "abc123def4567890"
OWN_KEY = "q7Zp2LmX9aVtR4cYw8Ns" + "3fGh6JkD"


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _scan(root: Path) -> cloud_setup.SetupScan:
    return cloud_setup.scan(root, REPO, SHA, [], [], [], root)


def _vercel(env: dict[str, str]) -> str:
    doc = {
        "headers": [
            {
                "source": "/api/(.*)",
                "headers": [
                    {"key": "Access-Control-Allow-Origin", "value": "*"},
                    {"key": "x-frame-options", "value": "DENY"},
                ],
            },
            {
                "source": "/(.*)",
                "headers": [{"key": "Strict-Transport-Security", "value": "max-age=63072000"}],
            },
        ],
        "env": env,
        "crons": [{"path": "/api/cron", "schedule": "0 5 * * *"}],
    }
    return json.dumps(doc, indent=2)


def test_vercel_json(tmp_path: Path) -> None:
    _write(tmp_path, "vercel.json", _vercel({"STRIPE_SECRET_KEY": OWN_KEY, "DB_URL": "@db-url"}))
    scan = _scan(tmp_path)
    out = {f.check_id: f for f in scan.findings}
    assert set(out) == {"code.hosting.cors_wildcard", "code.hosting.secret"}
    cors = out["code.hosting.cors_wildcard"]
    assert cors.severity == Severity.info and cors.evidence["found"] == ["/api/(.*)"]
    assert cors.evidence["lines"] == [7] and resolve(cors.check_id, "code").code == "SF-CLD-801"
    secret = out["code.hosting.secret"]
    # "@db-url" points at a secret stored at Vercel: a name, not a value.
    assert [w.split(" ")[0] for w in secret.evidence["found"]] == ["STRIPE_SECRET_KEY"]
    assert secret.severity == Severity.medium and secret.location == "me/shop/vercel.json#secret"
    assert OWN_KEY not in "".join(f.model_dump_json() for f in scan.findings)
    assert OWN_KEY not in json.dumps(scan.data)
    assert scan.data["hosting"] == [
        {
            "file": "vercel.json",
            "host": "Vercel",
            "headers": ["X-Frame-Options", "Strict-Transport-Security"],
            "crons": [
                {"path": "/api/cron", "schedule": "0 5 * * *", "file": None, "state": "unknown"}
            ],
            "found": 2,
        }
    ]


def test_a_clean_vercel_json_in_an_app_folder(tmp_path: Path) -> None:
    doc = {"env": {"API_TOKEN": "@api-token", "NODE_ENV": "production"}, "rewrites": []}
    _write(tmp_path, "apps/web/vercel.json", json.dumps(doc))
    scan = _scan(tmp_path)
    assert scan.findings == []
    assert scan.data["hosting"] == [
        {"file": "apps/web/vercel.json", "host": "Vercel", "headers": [], "crons": [], "found": 0}
    ]


NETLIFY = f"""[build]
  publish = "dist"
  [build.environment]
    NODE_VERSION = "22"

[context.production.environment]
  SENDGRID_API_KEY = "{OWN_KEY}"

[[headers]]
  for = "/*"
  [headers.values]
    Content-Security-Policy = "default-src 'self'"
    Access-Control-Allow-Origin = "*"
"""


def test_netlify_toml(tmp_path: Path) -> None:
    _write(tmp_path, "netlify.toml", NETLIFY)
    scan = _scan(tmp_path)
    out = {f.check_id: f for f in scan.findings}
    assert set(out) == {"code.hosting.cors_wildcard", "code.hosting.secret"}
    assert out["code.hosting.cors_wildcard"].evidence["found"] == ["/*"]
    assert out["code.hosting.secret"].evidence["lines"] == [7]
    assert scan.data["hosting"][0]["headers"] == ["Content-Security-Policy"]
    assert OWN_KEY not in "".join(f.model_dump_json() for f in scan.findings)


def test_wrangler_toml_vars(tmp_path: Path) -> None:
    text = 'name = "worker"\n[vars]\nAPI_HOST = "api.example.com"\n[env.staging.vars]\n'
    _write(tmp_path, "wrangler.toml", text + f'AUTH_TOKEN = "{OWN_KEY}"\n')
    scan = _scan(tmp_path)
    (found,) = scan.findings
    assert found.check_id == "code.hosting.secret" and found.evidence["lines"] == [5]
    # A Worker's file can't set response headers: nothing is said about them.
    assert scan.data["hosting"][0]["headers"] is None


@pytest.mark.parametrize(
    ("body", "places"),
    [
        ("[http_service]\n  internal_port = 8080\n  force_https = true\n", []),
        ("[http_service]\n  internal_port = 8080\n", ["[http_service]"]),
        ("[http_service]\n  internal_port = 8080\n  force_https = false\n", ["[http_service]"]),
        (
            "[[services]]\n  internal_port = 8080\n  [[services.ports]]\n    port = 80\n"
            '    handlers = ["http"]\n  [[services.ports]]\n    port = 443\n'
            '    handlers = ["tls", "http"]\n    force_https = true\n',
            ["services port 80"],
        ),
        ('[[services]]\n  [[services.ports]]\n    port = 5432\n    handlers = ["pg_tls"]\n', []),
    ],
)
def test_fly_toml_force_https(tmp_path: Path, body: str, places: list[str]) -> None:
    _write(tmp_path, "fly.toml", 'app = "shop"\n' + body)
    found = _scan(tmp_path).findings
    assert [f.check_id for f in found] == (["code.hosting.fly_no_https"] if places else [])
    if places:
        assert found[0].evidence["found"] == places and found[0].severity == Severity.medium
        assert resolve(found[0].check_id, "code").code == "SF-CLD-803"


RENDER = f"""services:
  - type: web
    name: api
    envVars:
      - key: DATABASE_URL
        fromDatabase:
          name: db
          property: connectionString
      - key: SESSION_SECRET
        generateValue: true
      - key: MAIL_PASSWORD
        value: {OWN_KEY}
      - key: API_KEY
        sync: false
  - type: web
    runtime: static
    name: site
    headers:
      - path: /*
        name: X-Content-Type-Options
        value: nosniff
databases:
  - name: db
    ipAllowList:
      - source: 0.0.0.0/0
        description: everywhere
  - name: closed
    ipAllowList: []
  - name: unsaid
"""


def test_render_yaml(tmp_path: Path) -> None:
    _write(tmp_path, "render.yaml", RENDER)
    scan = _scan(tmp_path)
    out = {f.check_id: f for f in scan.findings}
    assert set(out) == {"code.hosting.secret", "code.hosting.render_db_open"}
    # Generated, synced and database-linked values aren't written in the file.
    assert [w.split(" ")[0] for w in out["code.hosting.secret"].evidence["found"]] == [
        "MAIL_PASSWORD"
    ]
    # Only the list that names every address: an empty one is closed, a missing one isn't judged.
    assert out["code.hosting.render_db_open"].evidence["found"] == ["database db"]
    assert out["code.hosting.render_db_open"].evidence["lines"] == [25]
    assert scan.data["hosting"][0]["headers"] == ["X-Content-Type-Options"]


def test_which_files_are_hosting_config() -> None:
    assert hosting.host_of("fly.toml") == "Fly.io"
    assert hosting.host_of("apps/api/render.yaml") == "Render"
    assert hosting.host_of("vercel.json.example") is None
    assert hosting.host_of("render.yml") is None


def test_a_file_that_isnt_what_its_name_says_closes_nothing(tmp_path: Path) -> None:
    _write(tmp_path, "vercel.json", "{ not json")
    _write(tmp_path, "netlify.toml", "= = =")
    _write(tmp_path, "fly.toml", 'app = "shop"\n')
    scan = _scan(tmp_path)
    assert scan.findings == [] and scan.unread == {"vercel.json", "netlify.toml"}
    assert scan.keep_open("code.hosting.secret", {"file": "vercel.json"})
    assert not scan.keep_open("code.hosting.fly_no_https", {"file": "fly.toml"})
    assert scan.status == "ran: 1 file, 2 not readable, 0 found"


def test_a_symlinked_config_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text(_vercel({}), encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    try:
        (repo / "vercel.json").symlink_to(outside)
    except OSError:
        pytest.skip("this machine can't make symlinks")
    scan = _scan(repo)
    assert scan.findings == [] and scan.unread == {"vercel.json"}
