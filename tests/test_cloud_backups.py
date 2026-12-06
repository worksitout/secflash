"""Tests for the backup checks through fake APIs: Hetzner (backups off, an attached volume, an old
newest snapshot), DigitalOcean (backups off, an old newest snapshot, a token without the scope) and
Supabase (no point-in-time restore and no recent backup, a token without the permission). Also that
a backup finding can be marked as expected.

Uses: worker.jobs.cloud (hetzner, digitalocean, supabase), app.routes.cloud, respx,
tests.test_cloud_providers. Used by: pytest.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import respx
from sqlalchemy.orm import Session

from app.services.settings import set_setting
from core.findings import Severity
from tests.helpers import client, setup_admin
from tests.test_cloud_providers import (
    DO,
    SB,
    TOKEN,
    _check,
    _do_api,
    _do_backups,
    _do_firewall,
    _droplet,
    _hetzner_api,
    _ids,
    _sb_settings,
    _server,
)
from worker.jobs.cloud import digitalocean, hetzner, supabase

FIREWALL = {"id": 9, "name": "web", "rules": []}


def _ago(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


@respx.mock
def test_hetzner_flags_a_server_with_backups_off() -> None:
    _hetzner_api([_server("box", [9], backups=False)], [FIREWALL])
    findings, data = hetzner.check(TOKEN)
    f = _ids(findings)["cloud.hetzner.backups_off.box"]
    assert f.severity == Severity.medium and f.location == "hetzner:box"
    assert data["servers"][0]["backups"] is False


@respx.mock
def test_hetzner_is_quiet_with_backups_on_even_with_old_snapshots() -> None:
    old = {"created": _ago(400), "created_from": {"id": 1, "name": "box"}}
    _hetzner_api([_server("box", [9])], [FIREWALL], snapshots=[old])
    assert hetzner.check(TOKEN)[0] == []


@respx.mock
def test_hetzner_notes_an_attached_volume_and_not_a_loose_one() -> None:
    volumes = [{"id": 5, "name": "data", "server": 1}, {"id": 6, "name": "spare", "server": None}]
    _hetzner_api([_server("box", [9])], [FIREWALL], volumes=volumes)
    found = _ids(hetzner.check(TOKEN)[0])
    assert found["cloud.hetzner.volume_no_backup.data"].severity == Severity.info
    assert "cloud.hetzner.volume_no_backup.spare" not in found


@respx.mock
def test_hetzner_notes_when_the_newest_snapshot_is_old() -> None:
    snapshots = [
        {"created": _ago(200), "created_from": {"id": 1}},
        {"created": _ago(45), "created_from": {"id": 1}},
        {"created": _ago(1), "created_from": {"id": 2}},  # another server's
    ]
    _hetzner_api([_server("box", [9], backups=False)], [FIREWALL], snapshots=snapshots)
    f = _ids(hetzner.check(TOKEN)[0])["cloud.hetzner.old_snapshot.box"]
    assert f.severity == Severity.info and "45 days" in f.title


@respx.mock
def test_hetzner_says_nothing_about_a_recent_snapshot() -> None:
    snapshots = [{"created": _ago(3), "created_from": {"id": 1}}]
    _hetzner_api([_server("box", [9], backups=False)], [FIREWALL], snapshots=snapshots)
    assert list(_ids(hetzner.check(TOKEN)[0])) == ["cloud.hetzner.backups_off.box"]


def _do_covered(droplet_id: int = 1, name: str = "web") -> None:
    """One Droplet behind a harmless firewall, so only backup findings can show."""
    _do_api([_droplet(droplet_id, name)], [_do_firewall("fw", droplet_ids=[droplet_id])])


@respx.mock
def test_digitalocean_flags_a_droplet_with_backups_off_by_its_id() -> None:
    _do_covered()
    _do_backups({"1": {"droplet_id": 1, "backup_enabled": False}})
    findings, data = digitalocean.check(TOKEN)
    f = _ids(findings)["cloud.digitalocean.backups_off.1"]
    assert f.severity == Severity.medium and f.location == "digitalocean:web"
    assert data["droplets"][0]["backups"] is False and data["skipped"] == []


@respx.mock
def test_digitalocean_doesnt_guess_about_a_droplet_with_no_policy() -> None:
    _do_covered()
    _do_backups({})
    findings, data = digitalocean.check(TOKEN)
    assert findings == [] and data["droplets"][0]["backups"] is None


@respx.mock
def test_digitalocean_notes_when_the_newest_snapshot_is_old() -> None:
    _do_covered()
    snapshots = [
        {"resource_id": "1", "created_at": _ago(90).replace("+00:00", "Z")},
        {"resource_id": "2", "created_at": _ago(1)},
    ]
    _do_backups({"1": {"backup_enabled": False}}, snapshots)
    found = _ids(digitalocean.check(TOKEN)[0])
    assert found["cloud.digitalocean.old_snapshot.1"].severity == Severity.info
    assert "90 days" in found["cloud.digitalocean.old_snapshot.1"].title


@respx.mock
def test_a_digitalocean_token_without_the_snapshot_scope_still_checks_the_rest() -> None:
    _do_api([_droplet(1, "web")], [])
    _do_backups({"1": {"backup_enabled": False}})
    respx.get(f"{DO}/snapshots").mock(return_value=httpx.Response(403, json={}))
    findings, data = digitalocean.check(TOKEN)
    assert {"cloud.digitalocean.no_firewall.1", "cloud.digitalocean.backups_off.1"} == set(
        _ids(findings)
    )
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("Snapshot age", "snapshot:read")
    ]
    assert {call.request.method for call in respx.calls} == {"GET"}


@respx.mock
def test_a_digitalocean_token_that_cant_read_backups_says_so() -> None:
    _do_covered()
    respx.get(f"{DO}/droplets/backups/policies").mock(return_value=httpx.Response(403, json={}))
    findings, data = digitalocean.check(TOKEN)
    assert findings == []
    assert [p["check"] for p in data["skipped"]] == ["Droplet backups"]


def _supabase_api(backups: dict[str, Any] | None, status: int = 200) -> None:
    _sb_settings()
    respx.get(f"{SB}/projects").mock(
        return_value=httpx.Response(200, json=[{"id": "abc", "name": "shop"}])
    )
    respx.get(f"{SB}/projects/abc/advisors/security").mock(
        return_value=httpx.Response(200, json={"lints": []})
    )
    respx.get(f"{SB}/projects/abc/database/backups").mock(
        return_value=httpx.Response(status, json=backups or {})
    )


@respx.mock
def test_supabase_flags_a_database_with_no_backup_at_all() -> None:
    _supabase_api({"pitr_enabled": False, "backups": []})
    findings, data = supabase.check(TOKEN)
    f = _ids(findings)["cloud.supabase.no_backup.abc"]
    assert f.severity == Severity.medium and f.location == "supabase:shop"
    assert "no backup" in f.title and "Free" in f.fix
    assert data["projects"] == [{"name": "shop", "issues": 0, "pitr": False}]


@respx.mock
def test_supabase_is_quiet_with_point_in_time_restore_or_a_fresh_backup() -> None:
    _supabase_api({"pitr_enabled": True, "backups": []})
    assert supabase.check(TOKEN)[0] == []
    fresh = {"status": "COMPLETED", "inserted_at": _ago(1)}
    _supabase_api({"pitr_enabled": False, "backups": [fresh]})
    assert supabase.check(TOKEN)[0] == []


@respx.mock
def test_supabase_flags_a_stale_backup_and_skips_unfinished_ones() -> None:
    backups = [
        {"status": "COMPLETED", "inserted_at": _ago(9)},
        {"status": "PENDING", "inserted_at": _ago(0)},
    ]
    _supabase_api({"pitr_enabled": False, "backups": backups})
    f = _ids(supabase.check(TOKEN)[0])["cloud.supabase.no_backup.abc"]
    assert "9 days old" in f.title


@respx.mock
def test_a_supabase_token_without_backups_still_reads_the_advisors() -> None:
    _supabase_api(None, status=403)
    findings, data = supabase.check(TOKEN)
    assert findings == []
    assert data["projects"] == [{"name": "shop", "issues": 0, "pitr": None}]
    assert [(p["check"], p["needs"]) for p in data["skipped"]] == [
        ("Database backups", "Backups: Read")
    ]


@respx.mock
def test_a_backup_finding_can_be_marked_as_expected(db: Session) -> None:
    c = client()
    setup_admin(c)
    set_setting(db, "hetzner_token", TOKEN)
    _hetzner_api([_server("box", [9], backups=False)], [FIREWALL])
    row = _check(db)
    assert row is not None and row.status == "done"
    mark = {
        "scope": "cloud:hetzner",
        "check_id": "cloud.hetzner.backups_off.box",
        "location": "hetzner:box",
    }
    assert c.post("/api/expected", json={**mark, "expected": True}).status_code == 200
    shown = next(r for r in c.get("/api/cloud").json() if r["provider"] == "hetzner")
    assert shown["findings"] == []
    assert [f["code"] for f in shown["expected"]] == ["SF-CLD-104"]
