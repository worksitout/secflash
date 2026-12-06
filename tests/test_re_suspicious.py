"""Tests for suspicious files and links: URL pattern matching (path, host, query), signed links
kept without their query, third-party links never marked for fetching, the one-GET confirmation
(signature, not-HTML, missing files dropped) and the findings, including the Firebase database
that is reported but never tested. The full run is on the fake bad site.

Uses: worker.jobs.re_exposure.suspicious, tests.site.server. Used by: pytest.
"""

import httpx
import respx

from worker.jobs.re_exposure.suspicious import confirm, findings, match

PAGE = "https://shop.test/products"


def ids(hits: list[dict[str, object]]) -> dict[str, dict[str, object]]:
    return {str(h["id"]): h for h in hits}


def test_patterns_match_the_right_part_of_the_url() -> None:
    hits = ids(
        match(
            [
                "/exports/users-2026-01-01.csv",
                "../.env.production",
                "https://bucket.s3.amazonaws.com/a.pdf?X-Amz-Signature=abcdef0123456789&x=1",
                "https://abc.ngrok-free.app/",
                "https://shop-db.firebaseio.com/",
                "/about",
                "/static/app.js.map",
            ],
            PAGE,
            "shop.test",
        )
    )
    assert hits["url.data_export"]["same_site"] and hits["url.data_export"]["confirm"]
    assert hits["url.dotenv"]["url"] == "https://shop.test/.env.production"
    s3 = hits["url.presigned_s3"]
    assert s3["url"] == "https://bucket.s3.amazonaws.com/a.pdf"  # no signature kept
    assert not s3["same_site"] and not s3["confirm"]
    assert not hits["url.dev_tunnel"]["confirm"] and "url.firebase_rtdb" in hits
    assert "url.source_map" not in hits  # re_static's own check covers maps


@respx.mock
def test_confirm_reads_first_bytes_and_drops_missing_files() -> None:
    respx.get("https://shop.test/exports/users-2026-01-01.csv").mock(
        return_value=httpx.Response(200, text="id,email,name\n1,a,b\n2,c,d\n3,e,f\n4,g,h\n")
    )
    respx.get("https://shop.test/.env.production").mock(
        return_value=httpx.Response(
            200, text="<html>Not found</html>", headers={"content-type": "text/html"}
        )
    )
    hits = match(["/exports/users-2026-01-01.csv", "/.env.production"], PAGE, "shop.test")
    with httpx.Client() as client:
        by = ids(confirm(client, hits))
    assert by["url.data_export"]["confirmed"] is True
    assert by["url.dotenv"]["confirmed"] is False  # a soft 404 page isn't a .env file
    out = {f.check_id: f for f in findings(PAGE, list(by.values()))}
    assert set(out) == {"re.exposed_files"}
    assert out["re.exposed_files"].severity == "medium"
    assert "id,email" not in str(out["re.exposed_files"].evidence)  # no body kept


def test_unfetched_links_and_firebase() -> None:
    hits = match(
        ["https://abc.ngrok-free.app/", "/wp-admin/", "https://shop-db.firebaseio.com/"],
        PAGE,
        "shop.test",
    )
    out = {f.check_id: f for f in findings(PAGE, hits)}
    assert out["re.exposed_files"].severity == "medium"  # the tunnel link is the leak
    assert out["re.suspicious_links"].severity == "info"  # admin path: not confirmed yet
    assert out["re.firebase_database"].evidence["databases"] == ["shop-db.firebaseio.com"]


def test_a_category_or_tag_page_is_not_a_staging_copy() -> None:
    """Cyberwiki (scan 147): /category/testing/ is the category of testing articles."""
    staged = [
        h["url"]
        for h in match(
            ["/category/testing/", "/tags/private/", "/testing/", "/blog/old/post"],
            "https://wiki.test/",
            "wiki.test",
        )
        if h["id"] == "url.staging_path"
    ]
    assert staged == ["https://wiki.test/testing/", "https://wiki.test/blog/old/post"]
