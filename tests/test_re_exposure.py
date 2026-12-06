"""Tests for the RE exposure checks: the pure analysers (source maps, readability, comments,
internal hosts, routes, signing, WebMCP, framework detection, sensitive fields), the score and
fix prompts, merging per-script findings into one per app, and full runs of re_static and
re_probe on the bad and good fake test sites.

Uses: worker.jobs.re_exposure.*, core.scoring, tests.site.server. Used by: pytest.
"""

import json

from sqlalchemy.orm import Session

from core.findings import Category, FindingIn, Severity
from core.scoring import re_score, re_weight
from tests.helpers import client, setup_admin
from tests.site.server import FakeSite
from worker.jobs.re_exposure import framework, merge
from worker.jobs.re_exposure.fixes import finish, fix_for
from worker.jobs.re_exposure.probe import field_names, sensitive_fields
from worker.jobs.re_exposure.script_text import (
    dev_notes,
    inline_map,
    internal_hosts,
    is_obfuscated,
    is_readable,
    map_reference,
    parse_map,
    private_routes,
    signing_hits,
    webmcp_tools,
)
from worker.jobs.re_exposure.static import analyse_script, map_finding
from worker.main import run_one

READABLE = "\n".join(
    f"function computeOrderTotal{i}(orderItems) {{\n  const runningTotal = orderItems.length;\n"
    f"  return runningTotal;\n}}"
    for i in range(30)
)
MINIFIED = "function a(b){return b.length}" * 60


def test_map_reference_takes_the_last_comment() -> None:
    js = "var a=1;\n//# sourceMappingURL=old.map\nvar b=2;\n//# sourceMappingURL=app.js.map\n"
    assert map_reference(js) == "app.js.map"
    assert map_reference("/*# sourceMappingURL=x.css.map */") == "x.css.map"
    assert map_reference("var a=1;") is None


def test_parse_map_and_inline_maps() -> None:
    raw = json.dumps(
        {
            "version": 3,
            "mappings": "AAAA",
            "sources": ["src/a.ts", "node_modules/x/y.js"],
            "sourcesContent": ["const a = 1", ""],
        }
    ).encode()
    info = parse_map(raw)
    assert info == {"sources": 2, "own_sources": 1, "has_content": True, "examples": ["src/a.ts"]}
    assert parse_map(b"not json") is None
    assert parse_map(b'{"version": 3}') is None  # no mappings: not a source map
    import base64

    data = "data:application/json;base64," + base64.b64encode(raw).decode()
    assert inline_map(data) == raw
    assert inline_map("app.js.map") is None


def test_readability() -> None:
    assert is_readable(READABLE)
    assert not is_readable(MINIFIED)
    assert not is_readable("const x = 1;")  # too small to judge


def test_small_inline_scripts_are_not_the_bundle() -> None:
    # A readable 1.8 KB inline snippet (JSON-LD, config, an analytics tag) on an otherwise minified
    # site is not "production JavaScript isn't minified"; the same code as a bundle file is.
    snippet = READABLE[:1800]
    assert len(snippet) > 1000 and is_readable(snippet)

    def readable(url: str, text: str) -> bool:
        return any(f.check_id == "re.bundle_readable" for f in analyse_script(url, text, "x"))

    assert not readable("https://x/#inline-5", snippet)
    assert readable("https://x/static/app.js", snippet)
    # A big unminified inline block is the app's code shipped inline: still reported.
    assert readable("https://x/#inline-1", READABLE * 4)
    assert not readable("https://x/#inline-2", MINIFIED * 10)


def test_dev_notes_skip_licence_comments() -> None:
    js = "/*! jQuery v1 | MIT */ // TODO: fix this\nconsole.log(1); debugger;"
    n = dev_notes(js)
    assert n["comments"] == 1 and n["console"] == 2
    assert dev_notes("/*! licence */ var a = 1;") == {"comments": 0, "console": 0, "examples": []}


def test_obfuscated_files_are_spotted() -> None:
    names = ";".join(f"var _0x{i:04x}a1=_0x5b2c(0x{i:x})" for i in range(30))
    assert is_obfuscated(names)
    assert is_obfuscated("eval(function(p,a,c,k,e,d){return p})" + " " * 600)
    assert is_obfuscated('var s="' + "\\x61" * 300 + '"')
    assert not is_obfuscated(MINIFIED) and not is_obfuscated(READABLE)


def test_unreadable_files_mean_couldnt_check(db: Session) -> None:
    from app.models import App, CheckResult
    from app.services import re_exposure

    c = client()
    setup_admin(c)
    app = db.get(App, c.post("/api/apps", json={"url": "https://shop.example"}).json()["id"])
    assert app is not None
    db.add(
        CheckResult(
            app_id=app.id, source="re_static", data={"unreadable": ["https://shop.example/a.js"]}
        )
    )
    db.add(CheckResult(app_id=app.id, source="js_checks", data={}))
    db.flush()
    out = re_exposure.build(db, app)
    gives = {g["key"]: g for g in out["gives_away"]}
    assert out["unreadable_files"] == ["https://shop.example/a.js"]
    for key in ("keys", "routes", "hosts", "logic"):
        assert gives[key]["exposed"] is None and gives[key]["note"]
    # Source maps are still fetched for obfuscated files, and obfuscated code isn't readable.
    assert gives["source"]["exposed"] is False and gives["readable"]["exposed"] is False


def test_internal_hosts() -> None:
    js = (
        'a="https://staging.api.shop.com/x"; b="http://10.0.0.5:8080/y"; c="http://localhost:3000";'
        'd="https://api.shop.com"; e="https://db.corp/z"; f="https://shop.com/"'
    )
    assert internal_hosts(js, "shop.com") == [
        "10.0.0.5",
        "db.corp",
        "staging.api.shop.com",
    ]
    # Loopback is a library dev default (supabase-js), not a server an attacker can reach.
    assert internal_hosts('u="http://localhost:9999";v="http://127.0.0.1:54321"', "shop.com") == []


def test_private_routes() -> None:
    js = 'route("/admin/users"); go(`/internal`); x="/administrator"; y="/products"'
    assert private_routes(js) == ["/admin/users", "/internal"]
    api = 'fetch("/api/admin/export");get("/v2/internal/flags");x="/api/users"'
    assert private_routes(api) == [
        "/api/admin/export",
        "/v2/internal/flags",
    ]


def test_signing_and_webmcp() -> None:
    assert signing_hits('crypto.subtle.sign("HMAC", k, d)')
    assert signing_hits('const api_secret = "abcdefgh12345"')
    assert not signing_hits("const total = price * qty;")
    # esbuild --minify output of createHmac("sha256", SIGNING_SECRET): both names renamed.
    assert signing_hits('s=o("sha256",c).update(t).digest("hex")')
    assert signing_hits('importKey("raw",k,{name:"HMAC",hash:"SHA-256"},!1,["sign"])')
    assert not signing_hits('createHash("sha256").update(t)')
    assert not signing_hits('crypto.subtle.digest("SHA-256",d)')
    found, names = webmcp_tools(
        'navigator.modelContext.registerTool({name: "delete_order"}); x={name: "search"}'
    )
    assert found and names == ["delete_order", "search"]
    assert webmcp_tools("var a = 1") == (False, [])


def test_framework_detection() -> None:
    assert framework.detect([("https://x/_next/static/chunks/main.js", "")]) == "next"
    assert framework.detect([("https://x/assets/index-AbC12345.js", "")]) == "vite"
    assert framework.detect([("https://x/app.js", "var a=__webpack_require__(1)")]) == "webpack"
    assert framework.detect([("https://x/static/js/main.1a2b3c4d.js", "__webpack_require__")]) == (
        "cra"
    )
    assert framework.detect([("https://x/app.js", "var a = 1")]) == "plain"


def test_sensitive_fields_never_keep_values() -> None:
    names = field_names(
        {"user": {"id": 1, "email": "a@b.c", "isAdmin": True}, "items": [{"passwordHash": "x"}]}
    )
    assert names == {"user", "id", "email", "is_admin", "items", "password_hash"}
    assert sensitive_fields(names) == (["password_hash"], ["email", "is_admin"])


def test_score_counts_each_type_once() -> None:
    assert re_score([]) == 100
    rows = [
        ("re.source_map_public", "critical"),
        ("re.source_map_public", "critical"),  # a second file: still counted once
        ("re.comments_left", "info"),
        ("keys.aws-access-token", "critical"),
        ("keys.stripe-publishable", "info"),  # public by design: no weight
        ("headers.hsts_missing", "medium"),  # not an RE finding
    ]
    assert re_score(rows) == 100 - 30 - 3 - 30
    assert re_weight("exposed.git_HEAD", "critical") == 30
    assert (
        re_score(
            [
                (k, "critical")
                for k in ["re.source_map_public"] * 2
                + [
                    "keys.a",
                    "keys.b",
                    "exposed.git_HEAD",
                    "re.debug_endpoints",
                    "re.overexposed_response",
                ]
            ]
        )
        == 0
    )


def test_fixes_follow_the_framework_and_prompt() -> None:
    assert "build: { sourcemap: false }" in fix_for("re.source_map_public", "vite")
    assert "productionBrowserSourceMaps" in fix_for("re.source_map_public", "next")
    assert fix_for("re.source_map_public", "plain").startswith("Stop publishing .map files")
    f = finish(
        FindingIn(
            check_id="re.source_map_public",
            category=Category.re,
            severity=Severity.critical,
            title="Your original source code is public (source map)",
            location="https://x/app.js",
            summary="Anyone can read your code.",
            evidence={"file": "https://x/app.js"},
        ),
        "vite",
    )
    assert "sourcemap" in f.fix
    prompt = f.evidence["fix_prompt"]
    assert "https://x/app.js" in prompt and "vite" in prompt and f.fix in prompt


def _chunks(names: tuple[str, str]) -> list[FindingIn]:
    a, b = (f"https://x.example/_next/static/chunks/{n}.js" for n in names)
    return analyse_script(a, 'go("/admin");fetch("http://10.0.0.7/x")', "x.example") + (
        analyse_script(b, 'go("/admin/users");go("/admin")', "x.example")
        + [
            map_finding(a, a + ".map", {"has_content": False, "own_sources": 2}),
            map_finding(b, b + ".map", {"has_content": True, "own_sources": 9}),
        ]
    )


def test_per_file_findings_merge_into_one_per_app() -> None:
    """A Next.js build names /admin in several chunks: one finding, routes joined, files listed,
    and the same fingerprint after a redeploy renames every chunk."""
    merged = merge.per_app(_chunks(("aaa111", "bbb222")), "https://x.example")
    routes = [f for f in merged if f.check_id == "re.hidden_routes"]
    assert len(routes) == 1
    r = routes[0]
    assert r.location == "https://x.example"
    assert r.evidence["routes"] == ["/admin", "/admin/users"]
    assert [f.rsplit("/", 1)[-1] for f in r.evidence["files"]] == ["aaa111.js", "bbb222.js"]
    assert "file" not in r.evidence and r.evidence["file_count"] == 2
    assert "Seen in 2 files" in r.summary and "/admin/users" in r.title
    smap = next(f for f in merged if f.check_id == "re.source_map_public")
    assert smap.severity is Severity.critical and len(smap.evidence["maps"]) == 2
    hosts = next(f for f in merged if f.check_id == "re.internal_urls")
    assert hosts.evidence["files"] == [r.evidence["files"][0]]  # only the file that names it
    prompt = finish(r, "next").evidence["fix_prompt"]
    assert "aaa111.js" in prompt and "bbb222.js" in prompt

    redeployed = merge.per_app(_chunks(("ccc333", "ddd444")), "https://x.example")
    again = next(f for f in redeployed if f.check_id == "re.hidden_routes")
    assert again.fingerprint(1) == r.fingerprint(1)
    assert {f.check_id for f in merged} == {f.check_id for f in redeployed}
    assert len(merged) == len({f.check_id for f in merged})  # one per check


def test_a_changed_route_list_keeps_one_hidden_routes_issue(db: Session) -> None:
    """A live app once had 5 "Private-looking routes" rows: 4 per-chunk rows from a scan before
    the per-app merge (they closed as fixed when the merged row arrived) and 1 merged. The merged
    key holds: new chunks and a longer route list update the one row, never add another."""
    from app.models import App, Finding
    from app.services.findings import record_results
    from app.services.projects import default_project

    app = App(project_id=default_project(db).id, name="x", url="https://x.example", host="x")
    db.add(app)
    db.commit()

    def run(chunk: str, code: str) -> None:
        url = f"https://x.example/_next/static/chunks/{chunk}.js"
        merged = merge.per_app(analyse_script(url, code, "x.example"), app.url)
        record_results(db, app, "re_static", merged)
        db.commit()

    run("aaa111", 'go("/admin")')
    run("bbb222", 'go("/admin");go("/admin/billing");go("/admin/jobs")')
    rows = db.query(Finding).filter_by(app_id=app.id, check_id="re.hidden_routes").all()
    assert len(rows) == 1 and rows[0].status == "open"
    assert rows[0].title.endswith("/admin, /admin/billing, /admin/jobs")
    assert rows[0].evidence["routes"] == ["/admin", "/admin/billing", "/admin/jobs"]


def test_webmcp_merge_keeps_the_worst() -> None:
    reads = analyse_script("https://x/a.js", "navigator.modelContext;{name:'list_items'}", "x")
    writes = analyse_script("https://x/b.js", "registerTool({name:'delete_order'})", "x")
    (f,) = merge.per_app(reads + writes, "https://x")
    assert f.severity is Severity.medium and "delete_order" in f.title
    assert f.evidence["tools"] == ["delete_order", "list_items"]


def _scan(db: Session, url: str, kinds: list[str]) -> tuple[object, list[dict[str, object]]]:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": url}).json()
    r = c.post("/api/scans", json={"app_id": app["id"], "kinds": kinds})
    assert r.status_code == 201, r.json()
    while run_one(db):
        pass
    items = c.get("/api/issues", params={"app_id": app["id"]}).json()["items"]
    return c, items


def test_full_run_bad_site(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c, items = _scan(db, bad_app.url, ["page_visit", "re_static", "re_probe"])
    re_items = [i for i in items if i["category"] == "re"]
    ids = {i["check_id"] for i in re_items}
    assert {
        "re.source_map_public",
        "re.bundle_readable",
        "re.comments_left",
        "re.internal_urls",
        "re.hidden_routes",
        "re.client_side_signing",
        "re.webmcp_declared",
        "re.graphql_introspection",
        "re.openapi_public",
        "re.debug_endpoints",
        "re.verbose_errors",
        "re.overexposed_response",
        "re.api_no_rate_limit",
        "re.dom_state_data",
        "re.dom_client_values",
        "re.html_comments",
        "re.dom_hidden_admin",
        "re.dom_secret_key",
        "re.exposed_files",
        "re.firebase_database",
    } <= ids, ids
    files = next(i for i in re_items if i["check_id"] == "re.exposed_files")
    assert files["severity"] == "critical"  # the dump is there and starts like one
    kept = {f["url"].rsplit("/", 1)[-1]: f for f in files["evidence"]["files"]}
    assert kept["customers-2026-03-01.sql"]["confirmed"] is True
    assert "config.php.bak" not in kept  # asked once, not there: dropped
    assert "f00d-12-34.ngrok-free.app" in str(kept)  # a tunnel link is never fetched
    # The lazy admin chunk app.js imports was never loaded by the page, but was fetched and read.
    # One finding per check for the whole bundle, at the app's URL, listing the files.
    routes = [i for i in re_items if i["check_id"] == "re.hidden_routes"]
    assert len(routes) == 1, routes
    assert routes[0]["location"] == bad_app.url.rstrip("/")
    assert "/backoffice/refunds" in routes[0]["evidence"]["routes"]
    assert any(f.endswith("/static/backoffice-8kQ2xZ7f.js") for f in routes[0]["evidence"]["files"])
    for check in merge.PER_FILE_CHECKS:
        assert sum(1 for i in re_items if i["check_id"] == check) <= 1, check
    smap = next(i for i in re_items if i["check_id"] == "re.source_map_public")
    assert smap["severity"] == "critical"  # the map carries the original source
    mcp = next(i for i in re_items if i["check_id"] == "re.webmcp_declared")
    assert mcp["severity"] == "medium" and "delete_order" in mcp["title"]
    resp = next(i for i in re_items if i["check_id"] == "re.overexposed_response")
    assert "jane.doe" not in json.dumps(resp)  # field names only, never values
    assert all(i["fix"] and "fix_prompt" in str(i) for i in re_items)
    # jQuery is a known library, not the app's own code: none of these point at it.
    assert not any("jquery" in str(i["location"]) for i in re_items)


def test_rescan_keeps_one_route_finding_and_closes_old_per_file_ones(
    db: Session, allow_local: None, bad_app: FakeSite
) -> None:
    from app.models import App, Finding
    from core.findings import FindingStatus

    c = client()
    setup_admin(c)
    app = db.get(App, c.post("/api/apps", json={"url": bad_app.url}).json()["id"])
    assert app is not None
    # An open finding from before the merge, at a chunk URL a later deploy renamed.
    old = FindingIn(
        check_id="re.hidden_routes",
        category=Category.re,
        severity=Severity.medium,
        title="Private-looking routes named in JS: /admin",
        location=f"{app.url}/_next/static/chunks/3jif25q6sor-6.js",
    )
    db.add(
        Finding(
            app_id=app.id,
            fingerprint=old.fingerprint(app.id),
            source="re_static",
            check_id=old.check_id,
            category="re",
            severity="medium",
            title=old.title,
            location=old.location,
            status=FindingStatus.open,
        )
    )
    db.commit()
    first_ids: set[int] = set()
    for n in range(2):
        r = c.post("/api/scans", json={"app_id": app.id, "kinds": ["page_visit", "re_static"]})
        assert r.status_code == 201, r.json()
        while run_one(db):
            pass
        rows = db.query(Finding).filter_by(app_id=app.id, check_id="re.hidden_routes").all()
        assert {r.location: r.status for r in rows} == {old.location: "fixed", app.url: "open"}
        ids = {r.id for r in rows}
        assert n == 0 or ids == first_ids  # the second scan updated the same finding
        first_ids = ids


def test_full_run_good_site_is_silent(db: Session, allow_local: None) -> None:
    with FakeSite("good") as good:
        _, items = _scan(db, good.url, ["page_visit", "re_static", "re_probe"])
    assert [i["check_id"] for i in items if i["category"] == "re"] == []


def test_visit_queues_the_followers_once(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    from app.models import Job

    _scan(db, bad_app.url, ["page_visit", "js_checks", "re_static", "re_probe"])
    kinds = [j.kind for j in db.query(Job).all()]
    assert sorted(kinds) == ["js_checks", "page_visit", "re_probe", "re_static"]


def test_plan_endpoint_and_score(db: Session, allow_local: None, bad_app: FakeSite) -> None:
    c = client()
    setup_admin(c)
    app = c.post("/api/apps", json={"url": bad_app.url}).json()
    before = c.get(f"/api/apps/{app['id']}/re").json()
    assert before["checked"] is False and before["score"] is None
    assert all(g["exposed"] is None for g in before["gives_away"])
    c.post("/api/scans", json={"app_id": app["id"], "kinds": ["page_visit", "re_probe"]})
    while run_one(db):
        pass
    out = c.get(f"/api/apps/{app['id']}/re").json()
    assert out["checked"] and out["score"] == 0  # the bad site gives away everything
    assert [u.rsplit("/", 1)[1] for u in out["unreadable_files"]] == ["obfuscated.js"]
    # Parsed from the JS: the API call app.js makes, its router paths and the lazy chunk's route.
    calls = {(e["method"], e["url"]) for e in out["endpoints"]}
    assert ("GET", "/api/me") in calls
    paths = {r["path"] for r in out["routes"]}
    assert {"/admin/users", "/checkout", "/backoffice/refunds"} <= paths
    gives = {g["key"]: g["exposed"] for g in out["gives_away"]}
    assert gives["source"] and gives["keys"] and gives["api_map"] and gives["calls"]
    weights = [p["weight"] for p in out["plan"]]
    assert weights == sorted(weights, reverse=True) and weights[0] == 30
    assert all(p["fix_prompt"] for p in out["plan"])
    summary = c.get(f"/api/apps/{app['id']}/summary").json()
    assert summary["scores"]["re_exposure"] == 0


def test_good_site_scores_full(db: Session, allow_local: None) -> None:
    with FakeSite("good") as good:
        c = client()
        setup_admin(c)
        app = c.post("/api/apps", json={"url": good.url}).json()
        c.post("/api/scans", json={"app_id": app["id"], "kinds": ["page_visit", "re_probe"]})
        while run_one(db):
            pass
        out = c.get(f"/api/apps/{app['id']}/re").json()
    assert out["score"] == 100 and out["plan"] == []
    gives = {g["key"]: g["exposed"] for g in out["gives_away"]}
    assert gives["source"] is False and gives["api_map"] is False
