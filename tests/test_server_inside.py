"""Tests for the inside server audit: Lynis and AIDE output is parsed into findings, the local
server's audit adds them (and survives host-audit being down), and host-audit's own HTTP service
refuses calls without its token.

Uses: worker.jobs.server (inside, audit, hostaudit), infra/host-audit/control.py, the API client.
Used by: pytest.
"""

import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy.orm import Session

from app.models import Server, ServerAudit
from core.findings import Severity
from worker.jobs.server import audit as audit_job
from worker.jobs.server import hostaudit, inside, outside
from worker.main import run_one
from worker.queue import enqueue

LYNIS_REPORT = """\
# Lynis Report
report_version_major=1
lynis_version=3.0.8
hardening_index=62
warning[]=SSH-7412|Root can log in over SSH|PermitRootLogin|Set PermitRootLogin no|
suggestion[]=SSH-7408|Consider hardening SSH configuration|AllowTcpForwarding (set YES to NO)|-|
suggestion[]=PKGS-7392|Install unattended-upgrades|-|-|
"""

AIDE_LOG = """\
Start timestamp: 2026-10-14 09:00:00 +0000 (AIDE 0.18.3)
AIDE found differences between database and filesystem!!

Summary:
  Total number of entries:\t31204
  Added entries:\t\t1
  Removed entries:\t\t0
  Changed entries:\t\t2

---------------------------------------------------
Added entries:
---------------------------------------------------

f++++++++++++++++: /host/root/.ssh/authorized_keys2

---------------------------------------------------
Changed entries:
---------------------------------------------------

f   ...    . C.. : /host/etc/passwd
f   ...    . C.. : /host/usr/bin/sudo

---------------------------------------------------
Detailed information about changes:
---------------------------------------------------

File: /host/etc/passwd
 SHA256    : abc                              | def
"""


def test_parse_lynis() -> None:
    index, warnings, suggestions = inside.parse_lynis(LYNIS_REPORT)
    assert index == 62
    assert warnings[0] == {
        "test": "SSH-7412",
        "text": "Root can log in over SSH",
        "details": "PermitRootLogin",
        "fix": "Set PermitRootLogin no",
    }
    assert [s["test"] for s in suggestions] == ["SSH-7408", "PKGS-7392"]
    assert suggestions[1]["fix"] == ""  # Lynis writes "-" for empty fields


def test_lynis_findings_and_score() -> None:
    findings, data = inside.lynis_findings({"exit": 0, "report": LYNIS_REPORT}, "box")
    assert data == {"hardening_index": 62, "lynis_warnings": 1, "lynis_suggestions": 2}
    assert [f.severity for f in findings] == [Severity.medium, Severity.info, Severity.info]
    assert findings[0].check_id == "server.lynis.SSH-7412"
    assert "cisofy.com/lynis/controls/PKGS-7392" in findings[2].fix
    assert inside.lynis_findings({"exit": 1, "report": ""}, "box")[1] == {
        "lynis_error": "Lynis wrote no report"
    }


def test_parse_aide_strips_the_host_prefix() -> None:
    assert inside.parse_aide(AIDE_LOG) == {
        "added": ["/root/.ssh/authorized_keys2"],
        "removed": [],
        "changed": ["/etc/passwd", "/usr/bin/sudo"],
    }


def test_aide_baseline_then_changes() -> None:
    assert inside.aide_findings({"exit": 0, "baseline": True, "log": ""}, "box") == (
        [],
        {"aide_baseline": True},
    )
    findings, data = inside.aide_findings({"exit": 5, "baseline": False, "log": AIDE_LOG}, "box")
    assert data["aide_changes"] == {"added": 1, "removed": 0, "changed": 2}
    assert len(findings) == 1 and findings[0].title.startswith("3 system files changed")
    assert "added: /root/.ssh/authorized_keys2" in findings[0].evidence["paths"]
    clean = inside.aide_findings({"exit": 0, "baseline": False, "log": "no differences"}, "box")
    assert clean[0] == []
    broken = inside.aide_findings({"exit": 17, "baseline": False, "log": "bad config"}, "box")
    assert broken[0] == [] and "bad config" in broken[1]["aide_error"]


def _run_local_audit(db: Session, monkeypatch: pytest.MonkeyPatch, raw: Any) -> ServerAudit:
    monkeypatch.setattr(
        audit_job, "audit_outside", lambda host, port: outside.AuditResult(data={"x": 1})
    )
    monkeypatch.setattr(hostaudit, "configured", lambda: True)
    monkeypatch.setattr(hostaudit, "run_host_audit", lambda *a, **k: raw())
    server = Server(name="This server", host="secflash.example", is_local=True)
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


def test_local_server_gets_inside_findings(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = {
        "lynis": {"exit": 0, "report": LYNIS_REPORT},
        "aide": {"exit": 5, "baseline": False, "log": AIDE_LOG},
    }
    audit = _run_local_audit(db, monkeypatch, lambda: raw)
    assert audit.status == "done"
    assert audit.data["hardening_index"] == 62 and audit.data["inside"] is True
    ids = [f["check_id"] for f in audit.findings]
    assert ids[:2] == ["server.lynis.SSH-7412", "server.aide.files_changed"]  # worst first


def test_host_audit_down_keeps_outside_results(
    db: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    def down() -> dict[str, Any]:
        raise hostaudit.HostAuditError("could not reach host-audit: ConnectError")

    audit = _run_local_audit(db, monkeypatch, down)
    assert audit.status == "done" and audit.data["x"] == 1
    assert audit.data["inside"] is False and "ConnectError" in audit.data["inside_error"]


def _control_module(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("HOST_AUDIT_TOKEN", "t0ken")
    path = Path(__file__).parent.parent / "infra" / "host-audit" / "control.py"
    spec = importlib.util.spec_from_file_location("host_audit_control", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_control_needs_the_token_and_runs_only_known_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _control_module(monkeypatch)
    ran: list[str] = []
    mod.RUNNERS = {"lynis": lambda: ran.append("lynis") or {"exit": 0, "report": "x"}}
    srv = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        assert httpx.get(url + "/health").json() == {"status": "ok"}
        body = json.dumps({"tools": ["lynis", "rm -rf /"]})
        assert httpx.post(url + "/run", content=body).status_code == 401
        bad = {"Authorization": "Bearer nope"}
        assert httpx.post(url + "/run", content=body, headers=bad).status_code == 401
        ok = httpx.post(url + "/run", content=body, headers={"Authorization": "Bearer t0ken"})
        assert ok.status_code == 200 and list(ok.json()) == ["lynis"] and ran == ["lynis"]
    finally:
        srv.shutdown()
