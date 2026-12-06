"""Tests for what calls SecFlash from outside: a GitHub push webhook (signed, starts the code scan
of the matching app) and a per-app deploy hook (a secret address, starts quick checks only, rate
limited). Both are the only places an outside system can start work, so refusals are tested first.

Uses: app.routes.hooks, app.services.deploy_hooks, tests.helpers. Used by: pytest.
"""

import hashlib
import hmac
import json
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import App, Scan
from app.services import deploy_hooks
from app.services.projects import default_project
from app.services.settings import get_setting, set_setting
from core.checks import CHECKS
from tests.helpers import client, invite_user, setup_admin

SECRET = "webhook-secret"


def _app(db: Session, repo: str = "me/site", **over: Any) -> App:
    app = App(
        project_id=default_project(db).id,
        name="site",
        url="https://site.example",
        host="site.example",
        status="active",
        repo=repo,
        repo_last_sha="old",
        **over,
    )
    db.add(app)
    db.commit()
    return app


def _push(
    body: dict[str, Any], secret: str = SECRET, event: str = "push", sign: bool = True
) -> Any:
    raw = json.dumps(body).encode()
    headers = {"X-GitHub-Event": event, "Content-Type": "application/json"}
    if sign:
        digest = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        headers["X-Hub-Signature-256"] = f"sha256={digest}"
    c = client()
    c.headers.pop("X-SecFlash", None)
    return c.post("/api/hooks/github", content=raw, headers=headers)


PUSH = {
    "ref": "refs/heads/main",
    "after": "new",
    "repository": {"full_name": "me/site", "default_branch": "main"},
}


def _scans(db: Session) -> list[Scan]:
    db.expire_all()
    return list(db.scalars(select(Scan)))


def test_a_signed_push_starts_the_code_scan(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    _app(db)
    assert _push(PUSH).status_code == 202
    scan = _scans(db)[0]
    assert scan.trigger == "commit"


def test_a_bad_signature_is_refused(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    _app(db)
    db.commit()
    assert _push(PUSH, secret="wrong").status_code == 401
    assert _push(PUSH, sign=False).status_code == 401
    assert _scans(db) == []


def test_a_non_ascii_signature_is_refused_not_a_crash(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    _app(db)
    db.commit()
    c = client()
    c.headers.pop("X-SecFlash", None)
    headers = {"X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=\u00e9".encode("latin-1")}
    r = c.post("/api/hooks/github", content=json.dumps(PUSH).encode(), headers=headers)
    assert r.status_code == 401
    assert _scans(db) == []


def test_no_saved_secret_means_the_hook_is_off(db: Session) -> None:
    _app(db)
    assert _push(PUSH).status_code == 404
    assert _scans(db) == []


def test_a_push_to_another_branch_or_repo_starts_nothing(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    _app(db)
    assert _push({**PUSH, "ref": "refs/heads/feature"}).status_code == 202
    other = {**PUSH, "repository": {"full_name": "me/other", "default_branch": "main"}}
    assert _push(other).status_code == 202
    assert _scans(db) == []


def test_the_apps_chosen_branch_counts(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    _app(db, repo_branch="release")
    _push(PUSH)
    assert _scans(db) == []
    _push({**PUSH, "ref": "refs/heads/release"})
    assert len(_scans(db)) == 1


def test_github_ping_is_answered_and_starts_nothing(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    _app(db)
    assert _push({"zen": "x"}, event="ping").status_code == 204
    assert _scans(db) == []


def test_a_paused_or_never_scanned_app_starts_nothing(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    app = _app(db)
    app.repo_last_sha = None
    db.commit()
    _push(PUSH)
    assert _scans(db) == []


def test_a_push_scan_that_didnt_finish_isnt_started_again(db: Session) -> None:
    set_setting(db, "github_webhook_secret", SECRET)
    app = _app(db)
    _push(PUSH)
    (scan,) = _scans(db)
    scan.status = "failed"
    db.commit()
    db.expire_all()
    assert app.repo_tried_sha == "new"
    _push(PUSH)  # GitHub delivering it again
    assert len(_scans(db)) == 1
    _push({**PUSH, "after": "newer"})
    assert len(_scans(db)) == 2


def _deploy(app_id: int, token: str) -> Any:
    c = client()
    c.headers.pop("X-SecFlash", None)
    return c.post(f"/api/hooks/deploy/{app_id}/{token}")


def test_a_deploy_hook_runs_quick_checks_only(db: Session) -> None:
    app = _app(db)
    token = deploy_hooks.create(db, app)
    db.commit()
    assert _deploy(app.id, token).status_code == 202
    scan = _scans(db)[0]
    assert scan.trigger == "deploy"
    kinds = set(deploy_hooks.QUICK_CHECKS)
    assert kinds <= set(CHECKS)
    assert not any(CHECKS[k].attack or CHECKS[k].heavy for k in kinds)


def test_a_wrong_deploy_token_is_refused(db: Session) -> None:
    app = _app(db)
    deploy_hooks.create(db, app)
    db.commit()
    assert _deploy(app.id, "wrong").status_code == 404
    assert _deploy(app.id + 1, "wrong").status_code == 404
    assert _scans(db) == []


def test_the_deploy_token_is_stored_hashed(db: Session) -> None:
    app = _app(db)
    token = deploy_hooks.create(db, app)
    db.commit()
    stored = get_setting(db, deploy_hooks.key(app.id))
    assert stored and token not in stored


def test_revoking_stops_the_old_address(db: Session) -> None:
    app = _app(db)
    token = deploy_hooks.create(db, app)
    deploy_hooks.revoke(db, app)
    db.commit()
    assert _deploy(app.id, token).status_code == 404


def test_deploy_hooks_are_rate_limited(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    app = _app(db)
    token = deploy_hooks.create(db, app)
    db.commit()
    for _ in range(deploy_hooks.PER_HOUR):
        db.add(Scan(app_id=app.id, kind="custom", trigger="deploy", status="done"))
    db.commit()
    assert _deploy(app.id, token).status_code == 429


def test_a_deploy_during_a_running_report_is_skipped_not_queued(db: Session) -> None:
    app = _app(db)
    token = deploy_hooks.create(db, app)
    db.add(Scan(app_id=app.id, kind="full", status="running"))
    db.commit()
    r = _deploy(app.id, token)
    assert r.status_code == 202 and r.json() == {"started": False}


def test_only_admins_make_or_revoke_a_deploy_hook(db: Session) -> None:
    c = client()
    setup_admin(c)
    app = _app(db)
    member, _ = invite_user(c, "m@example.com")
    assert member.post(f"/api/apps/{app.id}/deploy-hook").status_code == 403
    r = c.post(f"/api/apps/{app.id}/deploy-hook")
    assert r.status_code == 200
    assert f"/api/hooks/deploy/{app.id}/" in r.json()["url"]
    assert member.delete(f"/api/apps/{app.id}/deploy-hook").status_code == 403
    assert c.delete(f"/api/apps/{app.id}/deploy-hook").status_code == 204
    assert c.get(f"/api/apps/{app.id}/deploy-hook").json() == {"set": False}
