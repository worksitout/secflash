"""Tests for the outside-in server audit: risky open ports and SSH password login are found
against local stand-ins, the SSRF guard blocks private hosts, and the API queues an audit as a
job that the worker runs and stores on the server.

Uses: socket, the API client, worker.main.run_one, worker.jobs.server. Used by: pytest.
"""

import socket
import threading
from collections.abc import Iterator
from datetime import timedelta

import pytest
from sqlalchemy.orm import Session

from app.models import Server, ServerAudit
from core.findings import Category, FindingIn, Severity
from core.targets import TargetBlocked
from tests.helpers import client, setup_admin
from worker.jobs.server import audit as audit_job
from worker.jobs.server import outside
from worker.main import run_one
from worker.queue import enqueue


def _listener(banner: bytes = b"") -> Iterator[int]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    srv.settimeout(0.2)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            with conn:
                if banner:
                    conn.sendall(banner)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    stop.set()
    t.join()
    srv.close()


@pytest.fixture
def db_port() -> Iterator[int]:
    yield from _listener()


@pytest.fixture
def ssh_port() -> Iterator[int]:
    yield from _listener(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")


def test_parse_auth_methods() -> None:
    err = "secflash-audit@1.2.3.4: Permission denied (publickey,password).\r\n"
    assert outside.parse_auth_methods(err) == ["publickey", "password"]
    assert outside.parse_auth_methods("Connection refused") == []


def test_finds_open_ports_and_password_ssh(
    allow_local: None, db_port: int, ssh_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outside, "ssh_auth_methods", lambda a, p: ["publickey", "password"])
    monkeypatch.setattr(outside, "bare_ip_site", lambda a: None)
    monkeypatch.setattr(outside, "ssh_algorithms", lambda a, p: {"kex": [], "cves": []})
    closed = _free_port()
    ports = {
        db_port: ("Test database", Severity.critical, "it is a database"),
        closed: ("Nothing here", Severity.critical, "closed"),
    }
    result = outside.audit_outside("127.0.0.1", ssh_port, ports)
    ids = {f.check_id for f in result.findings}
    assert ids == {f"server.port_open.{db_port}", "server.ssh_password_login"}
    assert result.data["ssh_banner"].startswith("SSH-2.0-OpenSSH")
    assert result.data["risky_open_ports"] == [db_port]


def test_ai_and_vector_tools_are_on_the_risky_list(
    allow_local: None, db_port: int, ssh_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    named = {port: outside.RISKY_PORTS[port][0] for port in (11434, 6333, 6334, 8888, 7860)}
    assert named == {
        11434: "Ollama",
        6333: "Qdrant",
        6334: "Qdrant (gRPC)",
        8888: "Jupyter",
        7860: "Gradio",
    }
    assert outside.RISKY_PORTS[11434][1] == Severity.critical  # no login at all
    assert 8000 not in outside.RISKY_PORTS  # Chroma's port is everyone's dev port
    assert len(outside.RISKY_PORTS) == 23  # one TCP connect each, nothing sent
    monkeypatch.setattr(outside, "ssh_auth_methods", lambda a, p: ["publickey"])
    monkeypatch.setattr(outside, "bare_ip_site", lambda a: None)
    monkeypatch.setattr(outside, "ssh_algorithms", lambda a, p: {"kex": [], "cves": []})
    ollama = {db_port: outside.RISKY_PORTS[11434]}  # a stand-in listening on a free port
    (found,) = outside.audit_outside("127.0.0.1", ssh_port, ollama).findings
    assert found.title == f"Ollama is open to the internet (port {db_port})"
    assert found.severity == Severity.critical and "no login" in found.summary


def test_keys_only_ssh_is_fine(
    allow_local: None, ssh_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(outside, "ssh_auth_methods", lambda a, p: ["publickey"])
    monkeypatch.setattr(outside, "bare_ip_site", lambda a: None)
    monkeypatch.setattr(outside, "ssh_algorithms", lambda a, p: {"kex": [], "cves": []})
    assert outside.audit_outside("127.0.0.1", ssh_port, {}).findings == []


def test_private_hosts_are_blocked() -> None:
    with pytest.raises(TargetBlocked):
        outside.audit_outside("10.0.0.5", 22, {})


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = int(s.getsockname()[1])
    s.close()
    return port


def test_api_queues_audit_and_worker_stores_it(
    db: Session, allow_local: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake(host: str, port: int) -> outside.AuditResult:
        assert host == "localhost" and port == 2222
        finding = FindingIn(
            check_id="server.ssh_password_login",
            category=Category.security,
            severity=Severity.medium,
            title="SSH accepts password logins",
        )
        return outside.AuditResult(findings=[finding], data={"ssh_banner": "SSH-2.0-x"})

    monkeypatch.setattr(audit_job, "audit_outside", fake)
    c = client()
    setup_admin(c)
    box = c.post("/api/servers", json={"name": "Box", "host": "localhost", "ssh_port": 2222})
    sid = box.json()["id"]
    assert c.get(f"/api/servers/{sid}/audits/latest").json() is None
    r = c.post(f"/api/servers/{sid}/audits")
    assert r.status_code == 201 and r.json()["status"] == "queued"
    assert c.post(f"/api/servers/{sid}/audits").status_code == 409  # one at a time

    while run_one(db):
        pass
    latest = c.get(f"/api/servers/{sid}/audits/latest").json()
    assert latest["status"] == "done"
    assert [f["check_id"] for f in latest["findings"]] == ["server.ssh_password_login"]
    assert c.get(f"/api/servers/{sid}").json()["last_audit_at"] is not None
    assert c.post(f"/api/servers/{sid}/audits").status_code == 201  # free again
    stuck = db.query(ServerAudit).filter_by(status="queued").one()
    stuck.created_at = stuck.created_at - timedelta(hours=1)  # the worker died mid-run
    db.commit()
    assert c.post(f"/api/servers/{sid}/audits").status_code == 201


def test_blocked_server_fails_the_audit(db: Session) -> None:
    server = Server(name="Inside", host="10.0.0.5")
    db.add(server)
    db.flush()
    audit = ServerAudit(server_id=server.id)
    db.add(audit)
    db.flush()
    enqueue(db, "server_audit", {"audit_id": audit.id}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.refresh(audit)
    assert audit.status == "failed" and "public" in audit.error


def _run_audit(db: Session, server: Server) -> ServerAudit:
    db.add(server)
    db.flush()
    audit = ServerAudit(server_id=server.id)
    db.add(audit)
    db.flush()
    enqueue(db, "server_audit", {"audit_id": audit.id}, max_attempts=1)
    db.commit()
    while run_one(db):
        pass
    db.refresh(audit)
    return audit


def test_local_server_on_localhost_skips_only_the_outside_part(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SECFLASH_BASE_URL on localhost (an SSH tunnel, no domain yet): the guard still refuses
    localhost as a target, but the audit runs the inside checks and says why outside was skipped
    instead of failing."""
    finding = FindingIn(
        check_id="server.lynis.SSH-7412",
        category=Category.security,
        severity=Severity.medium,
        title="SSH could be hardened",
    )

    def inside(result: outside.AuditResult, host: str) -> None:
        result.findings.append(finding)
        result.data["inside"] = True

    monkeypatch.setattr(audit_job, "add_inside", inside)
    audit = _run_audit(db, Server(name="This server", host="localhost", is_local=True))
    assert audit.status == "done" and not audit.error
    assert audit.data["outside"] is False
    assert "localhost is an internal name" in audit.data["outside_skipped"]
    assert "SECFLASH_BASE_URL" in audit.data["outside_skipped"]
    assert [f["check_id"] for f in audit.findings] == ["server.lynis.SSH-7412"]
    server = db.get(Server, audit.server_id)
    assert server is not None and server.last_audit_at is not None


def test_local_server_with_public_host_runs_outside(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        audit_job, "audit_outside", lambda h, p: outside.AuditResult(data={"host": h})
    )
    monkeypatch.setattr(audit_job, "add_inside", lambda r, h: None)
    audit = _run_audit(db, Server(name="This server", host="secflash.example", is_local=True))
    assert audit.status == "done" and audit.data["outside"] is True


def test_added_server_on_an_internal_name_still_fails(db: Session) -> None:
    # Only the local box gets the skip; an added server is the outside target itself.
    audit = _run_audit(db, Server(name="Box", host="localhost"))
    assert audit.status == "failed" and "internal name" in audit.error
