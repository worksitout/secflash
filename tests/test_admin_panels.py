"""Tests for the admin panels check: fingerprints decide (a plain 200 or a soft 404 never counts),
the bad fake site's phpMyAdmin, WordPress login, Tomcat manager, Ollama and Qdrant are found with
the right severity, each AI or vector tool is known by its own answer and by nothing else, the
good and soft-404 sites are silent, and a run through the job queue respects an excluded path.

Uses: worker.jobs.security.admin_panels, core.targets, the fake test site. Used by: pytest.
"""

import httpx
import pytest
from sqlalchemy.orm import Session

from app.models import App, Finding
from core.codes import resolve
from core.targets import guarded_client
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.security.admin_panels import AI_TOOLS, PANELS, check_panels, finding, match
from worker.jobs.security.exposed import CANDIDATES
from worker.main import run_one


def test_fingerprint_decides() -> None:
    h = httpx.Headers({})
    assert match("/phpmyadmin/", 200, h, b"<title>phpMyAdmin 5.2</title>") is not None
    # A 200 that isn't the panel (an SPA's index, a generic "Admin" page) is never reported.
    assert match("/phpmyadmin/", 200, h, b"<title>My shop</title>") is None
    assert match("/admin", 200, h, b"<title>Admin</title>") is None
    # The right page at the wrong status, or the wrong path, isn't either.
    assert match("/phpmyadmin/", 404, h, b"<title>phpMyAdmin</title>") is None
    assert match("/adminer.php", 200, h, b"<title>phpMyAdmin</title>") is None
    tomcat = httpx.Headers({"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'})
    hit = match("/manager/html", 401, tomcat, b"")
    assert hit is not None and hit.slug == "tomcat_manager"
    strapi = match("/admin", 200, h, b"<html><head><title>Strapi Admin</title>")
    assert strapi is not None and strapi.slug == "strapi"


AI_ANSWERS = {
    "ollama": ("/api/tags", b'{"models":[{"name":"llama3:latest","digest":"abc"}]}'),
    "qdrant": (
        "/collections",
        b'{"usage":{},"time":0.002,"status":"ok","result":{"collections":[{"name":"docs"}]}}',
    ),
    "chroma": ("/api/v2/heartbeat", b'{"nanosecond heartbeat": 1762765200000000000}'),
    "weaviate": (
        "/v1/meta",
        b'{"grpcMaxMessageSize":1,"hostname":"http://[::]:8080","modules":{},"version":"1.30"}',
    ),
    "open_webui": ("/api/config", b'{"status":true,"name":"Open WebUI","version":"0.6.0"}'),
    "gradio": ("/config", b'{"version":"5.0","mode":"blocks","components":[],"is_colab":false}'),
    "jupyter": ("/login", b"<html><head><title>Jupyter Server</title></head></html>"),
}


@pytest.mark.parametrize("slug", sorted(AI_ANSWERS))
def test_ai_and_vector_tools_are_known_by_their_answer(slug: str) -> None:
    path, body = AI_ANSWERS[slug]
    hit = match(path, 200, httpx.Headers({"content-type": "application/json"}), body)
    assert hit is not None and hit.slug == slug
    assert resolve(f"admin_panel.{slug}").code == "SF-SEC-310"
    # An API that answers has no login in front of it: the finding says the data is open.
    words = finding(hit, "https://shop.example" + path, 200, "").summary
    assert ("without asking for a key or a login" in words) is not hit.login
    # The same address answering something else, or asking for a key, is nothing.
    assert match(path, 200, httpx.Headers({}), b'{"ok":true,"version":"1.0"}') is None
    assert match(path, 200, httpx.Headers({}), b"<title>My shop</title>") is None
    assert match(path, 401, httpx.Headers({}), body) is None


def test_an_empty_ollama_or_another_models_list() -> None:
    h = httpx.Headers({})
    assert match("/api/tags", 200, h, b'{"models":[]}') is not None
    # A shop's own /api/tags (its product tags) is not Ollama.
    assert match("/api/tags", 200, h, b'{"tags":["sale","new"]}') is None
    assert match("/api/tags", 200, h, b'{"models":[{"id":7,"label":"sale"}]}') is None


def test_ai_tools_add_seven_requests_and_no_other_method() -> None:
    assert set(AI_TOOLS) == {path for path, _ in AI_ANSWERS.values()}
    assert len(PANELS) == 17  # ten admin paths and seven AI tools, one GET each
    open_apis = {p.slug for panels in AI_TOOLS.values() for p in panels if not p.login}
    assert open_apis == {"ollama", "qdrant", "chroma", "weaviate"}


def test_no_overlap_with_exposed_files_and_codes() -> None:
    assert not set(PANELS) & {p for p, *_ in CANDIDATES}
    assert resolve("admin_panel.phpmyadmin").code == "SF-SEC-310"


def test_bad_site(allow_local: None) -> None:
    with FakeSite("bad") as site, guarded_client(timeout=5) as c:
        out, data = check_panels(c, site.url)
    by = {f.check_id: f for f in out}
    assert set(by) == {
        "admin_panel.phpmyadmin",
        "admin_panel.wordpress_login",
        "admin_panel.tomcat_manager",
        "admin_panel.ollama",
        "admin_panel.qdrant",
    }
    assert by["admin_panel.ollama"].severity == "medium"
    assert by["admin_panel.ollama"].location == site.url + "/api/tags"
    assert "without asking for a key or a login" in by["admin_panel.qdrant"].summary
    assert by["admin_panel.phpmyadmin"].severity == "medium"
    assert by["admin_panel.wordpress_login"].severity == "info"
    assert by["admin_panel.phpmyadmin"].location == site.url + "/phpmyadmin/"
    assert by["admin_panel.phpmyadmin"].evidence == {
        "status": 200,
        "panel": "phpMyAdmin",
        "page_title": "phpMyAdmin",
    }
    assert by["admin_panel.tomcat_manager"].evidence["status"] == 401
    assert data["asked"] == len(PANELS)


def test_good_and_soft404_sites_are_silent(allow_local: None) -> None:
    for mode in ("good", "soft404"):
        with FakeSite(mode) as site, guarded_client(timeout=5) as c:
            out, _ = check_panels(c, site.url)
        assert out == [], mode


def test_through_the_queue(db: Session, allow_local: None) -> None:
    with FakeSite("bad") as site:
        c = client()
        setup_admin(c)
        app_id = c.post("/api/apps", json={"url": site.url}).json()["id"]
        c.post("/api/scans", json={"app_id": app_id, "kinds": ["admin_panels"]})
        while run_one(db):
            pass
        found = {f.check_id for f in db.query(Finding).filter_by(app_id=app_id, status="open")}
        assert "admin_panel.phpmyadmin" in found

        # Excluded from the scan scope: not asked, and the issue stays open.
        app = db.get(App, app_id)
        assert app is not None
        app.scope_exclude = "/phpmyadmin"
        db.flush()
        c.post("/api/scans", json={"app_id": app_id, "kinds": ["admin_panels"]})
        while run_one(db):
            pass
        db.expire_all()
        pma = db.query(Finding).filter_by(app_id=app_id, check_id="admin_panel.phpmyadmin").one()
        assert pma.status == "open"
