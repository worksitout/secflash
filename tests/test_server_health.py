"""Tests for the wider server audit end to end and for the five-minute health check: the audit adds
ports, the inventory and packages; a broken part stays a note; health readings are saved and alert
once per problem; server uptime goes through Gatus, with down and back up alerts.

Uses: worker.jobs.server (audit, health, hostaudit, ports, packages), worker.jobs.uptime,
app.routes.servers, app.mcptools.servers, tests.helpers. Used by: pytest.
"""

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.mcptools.servers import _posture
from app.models import Alert, CloudCheck, Job, Server, ServerAudit
from core.config import get_settings
from tests.helpers import client, setup_admin
from worker.jobs.server import audit as audit_job
from worker.jobs.server import health as health_job
from worker.jobs.server import hostaudit, outside, ports
from worker.jobs.uptime import (
    build_config,
    endpoint_key_for_server,
    sync_gatus_config,
    watch_port,
)
from worker.main import run_one
from worker.queue import enqueue

KEY_A = {"user": "root", "type": "ssh-ed25519", "fingerprint": "SHA256:aaa"}
KEY_B = {"user": "root", "type": "ssh-ed25519", "fingerprint": "SHA256:bbb"}
HEALTHY = {"memory": {"used_pct": 40}, "disks": [{"mount": "/", "used_pct": 50}], "oom_kills": 1}


def _inventory(keys: list[dict[str, str]] | None = None) -> dict[str, Any]:
    return {
        "health": HEALTHY,
        "listeners": [{"address": "0.0.0.0", "port": 8081, "scope": "public"}],  # noqa: S104
        "kernel": {"running": "1", "newest": "2", "reboot_needed": True},
        "os": {"id": "ubuntu", "version_id": "24.04"},
        "containers": {"data_found": True, "containers": []},
        "accounts": {"readable": True, "ssh_keys": keys or []},
    }


def _server(db: Session, *, local: bool = True) -> Server:
    server = Server(name="box", host="box.example", is_local=local)
    db.add(server)
    db.flush()
    return server


def _audit(db: Session, server: Server) -> ServerAudit:
    audit = ServerAudit(server_id=server.id)
    db.add(audit)
    db.flush()
    enqueue(db, "server_audit", {"audit_id": audit.id}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.refresh(audit)
    return audit


def _local_fakes(
    monkeypatch: pytest.MonkeyPatch, inventory: Any, package_raw: Any | None = None
) -> None:
    monkeypatch.setattr(
        audit_job,
        "local_outside",
        lambda host, port: outside.AuditResult(
            data={"host": host, "address": "1.2.3.4", "outside": True}
        ),
    )
    monkeypatch.setattr(ports, "scan", lambda addr, wanted, **kw: [22, 8081])
    monkeypatch.setattr(ports, "check_ipv6", lambda *a, **k: None)
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    monkeypatch.setattr(hostaudit, "run_host_audit", lambda *a, **k: {})
    monkeypatch.setattr(hostaudit, "run_inventory", inventory)
    monkeypatch.setattr(
        hostaudit, "run_packages", package_raw or (lambda: {"supported": False, "files": {}})
    )


def test_a_local_audit_adds_ports_inventory_and_packages(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _local_fakes(monkeypatch, lambda: _inventory())
    audit = _audit(db, _server(db))
    assert audit.status == "done"
    assert audit.data["open_ports"] == [22, 8081]
    assert audit.data["ports"][0]["exposure"] == "public"
    assert audit.data["kernel"]["reboot_needed"] is True
    assert audit.data["packages"]["checked"] is False
    ids = {f["check_id"] for f in audit.findings}
    assert {"server.reboot_needed", "server.port_exposed.8081"} <= ids
    assert "server.port_unexpected.8081" not in ids  # one port, one finding


def test_the_audit_uses_the_hetzner_firewall_of_this_server(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _local_fakes(monkeypatch, lambda: {**_inventory(), "hostname": "ubuntu-box"})
    db.add(
        CloudCheck(
            provider="hetzner",
            status="done",
            data={
                "servers": [
                    {"name": "other", "firewalled": True, "allowed_ports": [8081]},
                    {"name": "ubuntu-box", "firewalled": True, "allowed_ports": [22]},
                ]
            },
        )
    )
    audit = _audit(db, _server(db))
    assert audit.data["ports"][0]["exposure"] == "firewalled"
    assert audit.data["firewall"] == "Hetzner"


def _droplets(*rows: dict[str, Any]) -> CloudCheck:
    return CloudCheck(provider="digitalocean", status="done", data={"droplets": list(rows)})


def test_the_audit_uses_the_digitalocean_firewall_of_this_droplet(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    _local_fakes(monkeypatch, lambda: {**_inventory(), "hostname": "ubuntu-box"})
    db.add(_droplets({"name": "ubuntu-box", "firewalled": True, "allowed_ports": [22]}))
    audit = _audit(db, _server(db))
    assert audit.data["ports"][0]["exposure"] == "firewalled"
    assert audit.data["firewall"] == "DigitalOcean"


@pytest.mark.parametrize(
    "rows",
    [
        # Two Droplets may share a name: we can't tell which one this box is.
        [{"name": "ubuntu-box", "firewalled": True, "allowed_ports": [22]}] * 2,
        [{"name": "ubuntu-box", "firewalled": True, "allows_wide_range": True}],
        [{"name": "ubuntu-box", "firewalled": False, "allowed_ports": []}],
        # Saved by a check from before the ports were recorded.
        [{"name": "ubuntu-box", "firewalled": True}],
    ],
)
def test_a_firewall_that_cannot_be_pinned_down_is_not_used(
    db: Session, monkeypatch: pytest.MonkeyPatch, rows: list[dict[str, Any]]
) -> None:
    _local_fakes(monkeypatch, lambda: {**_inventory(), "hostname": "ubuntu-box"})
    db.add(_droplets(*rows))
    audit = _audit(db, _server(db))
    assert "firewall" not in audit.data
    assert audit.data["ports"][0]["exposure"] != "firewalled"


def test_a_second_audit_compares_with_the_last_finished_one(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = _server(db)
    _local_fakes(monkeypatch, lambda: _inventory([KEY_A]))
    assert "server.ssh_key_new" not in {f["check_id"] for f in _audit(db, server).findings}
    _local_fakes(monkeypatch, lambda: _inventory([KEY_A, KEY_B]))
    assert "server.ssh_key_new" in {f["check_id"] for f in _audit(db, server).findings}


def test_a_broken_inventory_stays_a_note(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> dict[str, Any]:
        raise hostaudit.HostAuditError("host-audit answered 500")

    _local_fakes(monkeypatch, broken)
    audit = _audit(db, _server(db))
    assert audit.status == "done"
    assert "500" in audit.data["inventory_error"]


def test_broken_packages_stay_a_note(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> dict[str, Any]:
        raise hostaudit.HostAuditError("too slow")

    _local_fakes(monkeypatch, lambda: _inventory(), broken)
    audit = _audit(db, _server(db))
    assert audit.status == "done" and audit.data["packages"]["checked"] is False
    assert "too slow" in audit.data["packages"]["reason"]


def test_a_remote_audit_runs_the_wider_port_check_but_no_inside_part(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        audit_job,
        "audit_outside",
        lambda host, port: outside.AuditResult(data={"host": host, "address": "1.2.3.4"}),
    )
    monkeypatch.setattr(ports, "scan", lambda addr, wanted, **kw: [8081])
    monkeypatch.setattr(ports, "check_ipv6", lambda *a, **k: None)
    called: list[str] = []
    monkeypatch.setattr(hostaudit, "run_inventory", lambda: called.append("x"))
    audit = _audit(db, _server(db, local=False))
    assert audit.data["open_ports"] == [8081] and called == []


def _health_run(db: Session, server: Server) -> None:
    enqueue(db, "server_health", {"server_id": server.id}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.refresh(server)


def _alerts(db: Session) -> list[Alert]:
    return list(db.scalars(select(Alert).where(Alert.kind == "server_health")))


def _set_health(monkeypatch: pytest.MonkeyPatch, **over: Any) -> None:
    monkeypatch.setattr(hostaudit, "run_health", lambda: {**HEALTHY, **over})


def test_the_health_job_saves_the_reading(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_health(monkeypatch)
    server = _server(db)
    _health_run(db, server)
    assert server.health["memory"] == {"used_pct": 40}
    assert server.health_at is not None
    assert _alerts(db) == []


def test_a_full_disk_alerts_once_and_again_only_after_recovering(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = _server(db)
    full = [{"mount": "/", "used_pct": 96}]
    _set_health(monkeypatch, disks=full)
    _health_run(db, server)
    _health_run(db, server)
    assert len(_alerts(db)) == 1
    assert _alerts(db)[0].severity == "critical" and "96%" in _alerts(db)[0].title
    assert _alerts(db)[0].link == f"/servers/{server.id}"
    _set_health(monkeypatch)
    _health_run(db, server)
    _set_health(monkeypatch, disks=full)
    _health_run(db, server)
    # It came back the same day: the same alert, counted, not a second message.
    (alert,) = _alerts(db)
    assert alert.repeats == 2 and alert.seen_at is None


def test_new_out_of_memory_kills_alert(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    server = _server(db)
    _set_health(monkeypatch, oom_kills=1)
    _health_run(db, server)  # the first reading only sets the baseline
    assert _alerts(db) == []
    _set_health(monkeypatch, oom_kills=4)
    _health_run(db, server)
    assert "killed a process for lack of memory" in _alerts(db)[0].title
    # The message links to the server's page instead of naming its Machine health card.
    assert _alerts(db)[0].message == "More kills in the next day won't alert again."
    assert _alerts(db)[0].link == f"/servers/{server.id}"
    _set_health(monkeypatch, oom_kills=6)
    _health_run(db, server)  # more kills the same day are the same problem
    assert len(_alerts(db)) == 1


def test_host_audit_down_keeps_the_last_reading_and_says_why(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = _server(db)
    _set_health(monkeypatch)
    _health_run(db, server)

    def broken() -> dict[str, Any]:
        raise hostaudit.HostAuditError("could not reach host-audit")

    monkeypatch.setattr(hostaudit, "run_health", broken)
    _health_run(db, server)
    assert server.health["memory"] == {"used_pct": 40}
    assert "could not reach" in server.health["error"]


def test_health_is_queued_every_five_minutes_only_for_the_local_box(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    local, remote = _server(db), Server(name="r", host="r.example")
    db.add(remote)
    db.commit()
    health_job.queue_due_health(db)
    health_job.queue_due_health(db)  # not twice while one waits
    db.commit()
    rows = list(db.scalars(select(Job).where(Job.kind == "server_health")))
    assert [j.payload["server_id"] for j in rows] == [local.id]
    while run_one(db):
        pass
    db.refresh(local)
    assert local.health_at is not None
    health_job.queue_due_health(db)  # just read: not due yet
    assert len(list(db.scalars(select(Job).where(Job.status == "queued")))) == 0
    local.health_at = utcnow() - timedelta(minutes=6)
    db.commit()
    health_job.queue_due_health(db)
    assert db.scalar(select(Job).where(Job.status == "queued")) is not None


def test_health_isnt_queued_without_host_audit(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hostaudit, "configured", lambda: False)
    _server(db)
    db.commit()
    health_job.queue_due_health(db)
    assert db.scalar(select(Job).where(Job.kind == "server_health")) is None


def test_gatus_watches_other_servers_by_tcp_but_not_its_own_box(db: Session) -> None:
    other = _server(db, local=False)
    other.ssh_port = 2222
    local = Server(name="me", host="me.example", is_local=True)
    db.add(local)
    db.flush()
    cfg = build_config([], servers=[other], check_dns=False)
    ep = next(e for e in cfg["endpoints"] if e["group"] == "servers")
    assert ep["name"] == f"server-{other.id}"
    assert ep["url"] == "tcp://box.example:2222"
    assert ep["conditions"] == ["[CONNECTED] == true"]
    assert endpoint_key_for_server(other.id) == f"servers_server-{other.id}"


def test_gatus_watches_a_port_that_was_open_when_ssh_is_closed(db: Session) -> None:
    other = _server(db, local=False)
    cfg = build_config([], servers=[other], watch_ports={other.id: 443}, check_dns=False)
    ep = next(e for e in cfg["endpoints"] if e["group"] == "servers")
    assert ep["url"] == "tcp://box.example:443"


def test_the_watched_port_comes_from_the_last_audit() -> None:
    assert watch_port(22, [22, 443]) == 22
    assert watch_port(22, [80, 443]) == 443
    assert watch_port(22, [80, 8080]) == 80
    assert watch_port(22, [9000]) == 9000
    assert watch_port(2222, []) == 2222
    assert watch_port(2222, None) == 2222


def test_gatus_leaves_out_a_server_the_guard_refuses(db: Session) -> None:
    other = Server(name="inner", host="10.0.0.5", is_local=False)
    db.add(other)
    db.flush()
    cfg = build_config([], servers=[other], check_dns=True)
    assert [e for e in cfg["endpoints"] if e["group"] == "servers"] == []


def test_config_sync_includes_only_remote_servers(db: Session, tmp_path: Any) -> None:
    remote = _server(db, local=False)
    db.add(Server(name="me", host="me.example", is_local=True))
    db.commit()
    target = tmp_path / "config.yaml"
    sync_gatus_config(db, str(target))
    text = target.read_text()
    assert f"server-{remote.id}" in text and "me.example" not in text


def _hook(state: str, server_id: int) -> None:
    get_settings.cache_clear()
    c = client()
    r = c.post(
        "/api/hooks/gatus",
        json={"endpoint": f"server-{server_id}", "state": state},
        headers={"Authorization": "Bearer tok"},
    )
    assert r.status_code == 204


def test_a_server_going_down_and_back_alerts(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATUS_WEBHOOK_TOKEN", "tok")
    server = _server(db, local=False)
    db.commit()
    _hook("triggered", server.id)
    _hook("resolved", server.id)
    get_settings.cache_clear()
    kinds = [a.kind for a in db.scalars(select(Alert).order_by(Alert.id))]
    assert kinds == ["server_down", "server_up"]


def test_uptime_route_answers_for_a_remote_server(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)
    server = _server(db, local=False)
    db.commit()
    seen: list[str] = []

    def fake(key: str) -> dict[str, Any]:
        seen.append(key)
        return {"available": True, "known": True, "healthy": True}

    monkeypatch.setattr("app.routes.servers.endpoint_uptime", fake)
    r = c.get(f"/api/servers/{server.id}/uptime")
    assert r.status_code == 200 and r.json()["healthy"] is True
    assert seen == [f"servers_server-{server.id}"]


def test_uptime_route_says_the_local_box_cant_watch_itself(db: Session) -> None:
    c = client()
    setup_admin(c)
    server = _server(db)
    db.commit()
    assert c.get(f"/api/servers/{server.id}/uptime").json() == {"available": False, "local": True}


def test_the_api_and_mcp_show_health_and_inventory(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = client()
    setup_admin(c)
    server = _server(db)
    _set_health(monkeypatch)
    _health_run(db, server)
    _local_fakes(monkeypatch, lambda: _inventory())
    _audit(db, server)
    body = c.get(f"/api/servers/{server.id}").json()
    assert body["health"]["memory"] == {"used_pct": 40} and body["health_at"]
    posture = _posture(db, server)
    assert posture["health"]["memory"] == {"used_pct": 40}
    assert posture["audit"]["inventory"]["untrusted_content"]["kernel"]["reboot_needed"] is True
