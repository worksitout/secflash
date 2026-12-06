"""Tests for servers: the local box is listed, can't be removed and follows SECFLASH_BASE_URL,
added hosts are normalised and go through the SSRF guard, duplicates are refused, rename and SSH
port edits.

Uses: the API client, core.config. Used by: pytest.
"""

import pytest
from sqlalchemy.orm import Session

from core.config import get_settings
from tests.helpers import client, setup_admin


def test_local_server_is_listed_and_kept(db: Session) -> None:
    c = client()
    setup_admin(c)
    servers = c.get("/api/servers").json()
    assert len(servers) == 1 and servers[0]["is_local"] and servers[0]["name"] == "This server"
    assert c.get("/api/servers").json() == servers  # created once, not on every read
    assert c.delete(f"/api/servers/{servers[0]['id']}").status_code == 409


def test_add_edit_remove(db: Session) -> None:
    c = client()
    setup_admin(c)
    r = c.post("/api/servers", json={"name": "Web 1", "host": "https://Box.Example.com/path"})
    assert r.status_code == 201
    box = r.json()
    assert box["host"] == "box.example.com" and box["ssh_port"] == 22 and not box["is_local"]
    dup = c.post("/api/servers", json={"name": "Again", "host": "box.example.com"})
    assert dup.status_code == 409

    r = c.patch(f"/api/servers/{box['id']}", json={"name": "Web one", "ssh_port": 2222})
    assert r.json()["name"] == "Web one" and r.json()["ssh_port"] == 2222
    assert c.get(f"/api/servers/{box['id']}").json()["ssh_port"] == 2222
    assert c.patch(f"/api/servers/{box['id']}", json={"ssh_port": 70000}).status_code == 422

    names = [s["name"] for s in c.get("/api/servers").json()]
    assert names == ["This server", "Web one"]  # the local box first
    assert c.delete(f"/api/servers/{box['id']}").status_code == 204
    assert c.get(f"/api/servers/{box['id']}").status_code == 404


def test_private_and_internal_hosts_are_refused(db: Session) -> None:
    c = client()
    setup_admin(c)
    for host in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "postgres", "db.internal", "a@b.com"):
        r = c.post("/api/servers", json={"name": "x", "host": host})
        assert r.status_code == 422, host
    assert c.post("/api/servers", json={"name": "ip", "host": "1.1.1.1"}).status_code == 201


def test_needs_login(db: Session) -> None:
    assert client().get("/api/servers").status_code == 401


def test_local_server_follows_the_base_url(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    """Created as localhost while SecFlash is reached over a tunnel; once SECFLASH_BASE_URL is the
    public domain, the local box's host follows so its outside checks can run."""
    c = client()
    setup_admin(c)
    try:
        monkeypatch.setenv("SECFLASH_BASE_URL", "http://localhost:3007")
        get_settings.cache_clear()
        assert c.get("/api/servers").json()[0]["host"] == "localhost"
        monkeypatch.setenv("SECFLASH_BASE_URL", "https://SecFlash.example/")
        get_settings.cache_clear()
        servers = c.get("/api/servers").json()
    finally:
        get_settings.cache_clear()
    assert len(servers) == 1 and servers[0]["host"] == "secflash.example"
