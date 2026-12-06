"""Tests for the Protections page: the catalogue's rules (outside tools only, one paid card, real
https links, nothing that talks SecFlash down), ufw and AIDE read by host-audit and judged by
Verify, each state source joined into the read (server Verify, web firewall, DMARC, DNSSEC, GitHub
settings, heartbeat), the roll-up over apps, no state when nothing is known, and who may read and
who may check.

Uses: tests.helpers, tests.trash_helpers, infra/host-audit/posture.py, core.protection_catalogue,
app.services.protection_page, worker.jobs.server.posture. Used by: pytest.
"""

import importlib.util
import json
import re
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import App, CheckResult, CloudCheck, Job, Server, ServerProtection
from app.services import protection_page as page
from core.protection_catalogue import CATALOGUE, CATEGORIES, TOOLS
from core.protections import BY_ID
from tests.helpers import client, invite_user, setup_admin
from tests.trash_helpers import add_app
from worker.jobs.server.posture import EVALUATORS, Facts

ROOT = Path(__file__).parent.parent
# Words the page must never use about SecFlash (owner, 2026-11-17).
FORBIDDEN = re.compile(
    r"can.t check|not checked|cannot|couldn.t check|"
    r"secflash (can.t|doesn.t|does not|won.t|isn.t able)",
    re.I,
)


def _posture() -> Any:
    spec = importlib.util.spec_from_file_location(
        "host_audit_posture_page", ROOT / "infra" / "host-audit" / "posture.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


# --- The catalogue -------------------------------------------------------------------------


def test_catalogue_is_outside_tools_with_one_paid_card() -> None:
    ids = [t.id for t in CATALOGUE]
    assert len(ids) == len(set(ids)) == 27
    categories = {c for c, _, _ in CATEGORIES}
    assert {t.category for t in CATALOGUE} == categories  # every category has a card
    assert [t.id for t in CATALOGUE if t.cost == "paid"] == ["storagebox"]
    assert TOOLS["storagebox"].alternative == "b2" and TOOLS["b2"].cost == "tier"
    # SecFlash's own features aren't listed: this page is what to add around it.
    for own in ("sitewatch", "hostwatch", "images", "restore", "codescan", "channel", "drill"):
        assert own not in TOOLS
    for t in CATALOGUE:
        assert t.name and t.by and t.sentence and t.what, t.id
        assert t.link.url.startswith("https://"), t.id
        assert t.account is None or t.account.url.startswith("https://"), t.id
        assert not t.alternative or t.alternative in TOOLS, t.id
        assert t.all_steps, t.id
        assert not (t.registry and (t.source or t.steps)), t.id  # one copy of the steps
        assert not t.registry or t.registry in BY_ID, t.id


def test_catalogue_reuses_the_registry_steps_and_verify() -> None:
    assert TOOLS["crowdsec"].all_steps is BY_ID["crowdsec"].steps
    assert TOOLS["restic"].all_steps is BY_ID["backups"].steps
    for t in CATALOGUE:
        if t.registry:
            assert t.state_source == "server" and t.registry in EVALUATORS, t.id
    known = {t.id for t in CATALOGUE if t.state_source}
    assert {"cloudflare", "dmarc", "dnssec", "dependabot", "pushprotect", "healthchecks"} < known
    for nothing in ("arcjet", "turnstile", "coraza", "lynis", "falco", "dockerbench", "renovate"):
        assert TOOLS[nothing].state_source == ""
    for nothing in ("gitleaks", "b2", "storagebox", "uptimerobot"):
        assert TOOLS[nothing].state_source == ""


def test_catalogue_never_talks_secflash_down() -> None:
    out = page._tool_out  # the words exactly as the page gets them
    for t in CATALOGUE:
        text = json.dumps(out(t, {}))
        assert not FORBIDDEN.search(text), (t.id, FORBIDDEN.search(text))
    assert not FORBIDDEN.search(json.dumps(CATEGORIES))


def test_memory_only_where_it_is_heavy() -> None:
    assert {t.id for t in CATALOGUE if t.memory} == {"crowdsec", "falco"}


# --- ufw and AIDE: host-audit's file reads and Verify ----------------------------------------


def test_host_audit_reads_ufw_and_aide(tmp_path: Path) -> None:
    posture = _posture()
    assert posture.ufw(tmp_path) == {"installed": False, "enabled": False}
    assert posture.aide(tmp_path) == {"installed": None, "database": False}  # no dpkg here
    _write(tmp_path, "etc/ufw/ufw.conf", "# /etc/ufw/ufw.conf\nENABLED=no\nLOGLEVEL=low\n")
    assert posture.ufw(tmp_path) == {"installed": True, "enabled": False}
    _write(tmp_path, "etc/ufw/ufw.conf", "ENABLED=yes\nLOGLEVEL=low\n")
    assert posture.ufw(tmp_path) == {"installed": True, "enabled": True}
    _write(tmp_path, "var/lib/dpkg/status", "Package: aide\nStatus: install ok installed\n")
    assert posture.aide(tmp_path) == {"installed": True, "database": False}
    _write(tmp_path, "var/lib/aide/aide.db", "x")
    assert posture.aide(tmp_path) == {"installed": True, "database": True}
    facts = posture.collect(tmp_path, tmp_path / "proc")
    assert facts["ufw"]["enabled"] is True and facts["aide"]["database"] is True


def test_verify_judges_ufw_and_aide() -> None:
    ufw, aide = EVALUATORS["ufw"], EVALUATORS["aide"]
    assert ufw(Facts(inside={"ufw": {"installed": True, "enabled": True}}))[0] == "on"
    status, detail, _ = ufw(Facts(inside={"ufw": {"installed": True, "enabled": False}}))
    assert status == "off" and "switched off" in detail
    assert ufw(Facts(inside={"ufw": {"installed": False, "enabled": False}}))[0] == "off"
    assert aide(Facts(inside={"aide": {"installed": True, "database": True}}))[0] == "on"
    status, detail, _ = aide(Facts(inside={"aide": {"installed": True, "database": False}}))
    assert status == "off" and "aideinit" in detail
    assert aide(Facts(inside={"aide": {"installed": False, "database": False}}))[0] == "off"
    assert aide(Facts(inside={"aide": {"installed": None, "database": False}}))[0] == "unknown"
    # No inside facts, or a host-audit from before it read these: unknown, never on or off.
    for check in (ufw, aide):
        assert check(Facts())[0] == "unknown"
        status, detail, _ = check(Facts(inside={"processes": []}))
        assert status == "unknown" and "update.sh" in detail
    assert BY_ID["ufw"].inside and BY_ID["aide"].inside
    assert "ufw enable" in BY_ID["ufw"].steps[1].cmd  # then SSH limited to your address
    assert BY_ID["aide"].steps[-1].cmd == "sudo aideinit"


# --- Joining states: the pure parts ---------------------------------------------------------


def test_roll_up_over_apps() -> None:
    def parts(*states: str) -> list[dict[str, str]]:
        return [{"name": f"a{i}", "state": s} for i, s in enumerate(states)]

    assert page.roll_up([], "apps") == (None, "")
    assert page.roll_up(parts("on", "on"), "apps") == ("on", "On")
    assert page.roll_up(parts("off", "off"), "apps") == ("off", "Off")
    assert page.roll_up(parts("on", "off", "on"), "apps") == ("attention", "On for 2 of 3 apps")
    assert page.roll_up(parts("on", "attention"), "repos") == ("attention", "On for 1 of 2 repos")
    assert page.roll_up(parts("attention", "off"), "apps") == ("attention", "Needs attention")


def test_what_a_check_result_says() -> None:
    assert page._app_state("waf", {"detected": True}) == "on"
    assert page._app_state("waf", {"detected": False}) == "off"
    assert page._app_state("waf", {}) is None
    assert page._app_state("dnssec", {"dnssec": True}) == "on"
    assert page._app_state("dnssec", {"dnssec": False}) == "off"
    assert page._app_state("dnssec", {"caa": []}) is None  # the DS lookup didn't answer
    assert page._app_state("dmarc", {"dmarc": []}) == "off"
    record = "v=DMARC1; p=none; rua=mailto:x@example.com"
    assert page._app_state("dmarc", {"dmarc": [record]}) == "on"
    assert page._app_state("dmarc", {"dmarc": ["v=DMARC1; p=none"]}) == "attention"
    assert page._app_state("dmarc", {"skipped": "not a domain name"}) is None


def test_what_a_repo_says() -> None:
    assert page._repo_state(["on", "on"]) == "on"
    assert page._repo_state(["off", "off"]) == "off"
    assert page._repo_state(["on", "off"]) == "attention"
    assert page._repo_state(["on", "unavailable"]) is None  # a private repo's plan lacks it
    assert page._repo_state(["needs_permission", "needs_permission"]) is None


# --- The API (needs the test database) -------------------------------------------------------


def _tools(c: Any) -> dict[str, dict[str, Any]]:
    r = c.get("/api/protections")
    assert r.status_code == 200, r.text
    return {t["id"]: t for t in r.json()["tools"]}


def _result(db: Session, app_id: int, source: str, data: dict[str, Any]) -> None:
    db.add(CheckResult(app_id=app_id, source=source, data=data))
    db.commit()


def test_read_with_nothing_known_shows_no_state(db: Session) -> None:
    c = client()
    setup_admin(c)
    body = c.get("/api/protections").json()
    assert [cat["name"] for cat in body["categories"]] == [name for _, name, _ in CATEGORIES]
    assert body["categories"][0]["protects"] == "site" and body["categories"][-1]["protects"] == ""
    tools = {t["id"]: t for t in body["tools"]}
    assert len(tools) == 27
    # Nothing verified, no app scanned, no GitHub: every state is empty but the heartbeat's.
    stated = {i for i, t in tools.items() if t["state"] is not None}
    assert stated == {"healthchecks"} and tools["healthchecks"]["state"] == "off"
    assert tools["crowdsec"]["state_label"] == "" and tools["crowdsec"]["detail"] == ""
    assert tools["crowdsec"]["checkable"] and not tools["arcjet"]["checkable"]
    assert not tools["dependabot"]["checkable"]  # GitHub isn't connected
    assert tools["fail2ban"]["alternative"] == {"id": "crowdsec", "name": "CrowdSec"}
    assert tools["crowdsec"]["memory"] == "150 MB" and tools["fail2ban"]["memory"] == ""
    assert any("COMPOSE_PROFILES" in s["cmd"] for s in tools["crowdsec"]["steps"])
    assert tools["healthchecks"]["account"]["url"].startswith("https://healthchecks.io")
    assert tools["coraza"]["account"] is None
    assert not FORBIDDEN.search(json.dumps(body))


def test_server_states_come_from_the_local_verify(db: Session) -> None:
    c = client()
    setup_admin(c)
    c.get("/api/protections")  # the box SecFlash runs on is added on first read
    local = db.scalar(select(Server).where(Server.is_local.is_(True)))
    assert local is not None
    now = utcnow()
    rows = {
        "crowdsec": ("on", "CrowdSec and its firewall bouncer are both running.", {}),
        "ssh_keys_only": (
            "on",
            "sshd_config turns passwords off. (Couldn't check from the internet: private address)",
            {},
        ),
        "fail2ban": ("not_used", "CrowdSec is running here, and one of the two is enough.", {}),
        "ssh_wireguard": ("off", "SSH still answers from the internet on port 22.", {}),
        "backups": ("off", "The last backup finished 3 days ago.", {"last_ok": "2026-11-14"}),
        "auto_patches": (
            "unknown",
            "The inside checks aren't set up, so SecFlash can't look at this box's settings.",
            {},
        ),
        "ufw": ("off", "ufw isn't set up on this server.", {"installed": False}),
        "aide": ("off", "AIDE is installed but has no list of files yet.", {"installed": True}),
    }
    for pid, (status, detail, evidence) in rows.items():
        db.add(
            ServerProtection(
                server_id=local.id,
                protection_id=pid,
                status=status,
                detail=detail,
                evidence=evidence,
                verified_at=now,
            )
        )
    db.commit()
    body = c.get("/api/protections").json()
    tools = {t["id"]: t for t in body["tools"]}
    assert tools["crowdsec"]["state"] == "on" and tools["crowdsec"]["checked_at"]
    assert tools["sshkeys"]["state"] == "on" and tools["sshkeys"]["detail"] == ""
    assert tools["fail2ban"]["state"] is None  # CrowdSec does that job here
    assert tools["wireguard"]["state"] == "off" and "port 22" in tools["wireguard"]["detail"]
    assert tools["restic"]["state"] == "attention"  # it ran once and stopped
    assert tools["restic"]["state_label"] == "Needs attention"
    assert tools["patches"]["state"] is None and tools["patches"]["detail"] == ""
    assert tools["ufw"]["state"] == "off" and tools["aide"]["state"] == "attention"
    assert tools["diun"]["state"] is None  # never verified
    assert not FORBIDDEN.search(json.dumps(body))


def test_site_and_domain_states_roll_up_over_active_apps(db: Session) -> None:
    c = client()
    setup_admin(c)
    one, two, three = add_app(c, "one"), add_app(c, "two"), add_app(c, "three")
    paused = add_app(c, "paused")
    row = db.get(App, paused)
    assert row is not None
    row.status = "paused"
    db.commit()
    _result(db, one, "waf_present", {"detected": False})
    _result(db, one, "waf_present", {"detected": True})  # the newest result counts
    _result(db, two, "waf_present", {"detected": True})
    _result(db, three, "waf_present", {"detected": False})
    _result(db, three, "waf_present", {"blocked": {"vendor": "x"}})  # a blocked look says nothing
    _result(db, paused, "waf_present", {"detected": False})
    for app_id in (one, two):
        _result(db, app_id, "dns_hygiene", {"dnssec": True})
    _result(db, one, "email_dns", {"dmarc": []})
    _result(db, two, "email_dns", {"dmarc": []})
    tools = _tools(c)
    waf = tools["cloudflare"]
    assert waf["state"] == "attention" and waf["state_label"] == "On for 2 of 3 apps"
    assert waf["parts"] == [
        {"name": "one.example", "state": "on"},
        {"name": "two.example", "state": "on"},
        {"name": "three.example", "state": "off"},
    ]
    assert tools["dnssec"]["state"] == "on" and tools["dnssec"]["state_label"] == "On"
    assert len(tools["dnssec"]["parts"]) == 2  # the app with no DNS result isn't counted
    assert tools["dmarc"]["state"] == "off" and tools["dmarc"]["state_label"] == "Off"
    assert not tools["cloudflare"]["checkable"]  # read on each report


def test_repo_states_come_from_the_github_check(db: Session) -> None:
    c = client()
    setup_admin(c)

    def repo(name: str, **parts: str) -> dict[str, Any]:
        return {"repo": name, "private": False, "branch": "main", "parts": parts}

    on = {"dependabot_alerts": "on", "dependabot_updates": "on"}
    db.add(
        CloudCheck(
            provider="github",
            status="done",
            checked_at=utcnow(),
            data={
                "repos": [
                    repo("me/shop", **on, secret_scanning="on", push_protection="off"),
                    repo(
                        "me/api", **on, secret_scanning="unavailable", push_protection="unavailable"
                    ),
                ]
            },
        )
    )
    db.commit()
    tools = _tools(c)
    assert tools["dependabot"]["state"] == "on" and len(tools["dependabot"]["parts"]) == 2
    assert tools["dependabot"]["checked_at"]
    push = tools["pushprotect"]
    assert push["state"] == "attention" and push["state_label"] == "Needs attention"
    assert push["parts"] == [{"name": "me/shop", "state": "attention"}]
    assert tools["renovate"]["state"] is None and tools["gitleaks"]["state"] is None


def test_heartbeat_state_follows_the_setting(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert _tools(c)["healthchecks"]["state"] == "off"
    r = c.put("/api/settings", json={"heartbeat_url": "https://hc-ping.com/abc"})
    assert r.status_code == 200, r.text
    assert _tools(c)["healthchecks"]["state"] == "on"
    assert _tools(c)["uptimerobot"]["state"] is None


def test_members_read_and_only_admins_check(db: Session) -> None:
    c = client()
    setup_admin(c)
    member, _ = invite_user(c)
    assert len(_tools(member)) == 27
    assert member.post("/api/protections/crowdsec/check").status_code == 403
    assert client().get("/api/protections").status_code == 401

    r = c.post("/api/protections/crowdsec/check")
    assert r.status_code == 202, r.text
    tools = {t["id"]: t for t in r.json()["tools"]}
    assert tools["crowdsec"]["checking"] and not tools["fail2ban"]["checking"]
    jobs = list(db.scalars(select(Job).where(Job.kind == "server_verify")))
    assert len(jobs) == 1 and jobs[0].payload["ids"] == ["crowdsec"]  # the same Verify job
    assert c.post("/api/protections/crowdsec/check").status_code == 409  # already running

    assert c.post("/api/protections/arcjet/check").status_code == 422  # nothing to read
    assert c.post("/api/protections/cloudflare/check").status_code == 422  # read on each report
    assert c.post("/api/protections/nope/check").status_code == 404
    assert c.post("/api/protections/dependabot/check").status_code == 422  # GitHub not connected
    c.put("/api/settings", json={"github_token": "github_pat_TEST"})
    assert c.post("/api/protections/dependabot/check").status_code == 202
    assert db.scalar(select(Job).where(Job.kind == "cloud_check")) is not None
