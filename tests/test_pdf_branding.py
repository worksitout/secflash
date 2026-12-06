"""Tests for the report PDF branding: the logo check takes one whole small PNG and nothing else
(an SVG, a PNG with data after its end, a bad checksum, a huge picture in a small file, too many
bytes), the name and paper size, the routes (admins only; the render bundle carries what was
saved) and the own-origin rule the worker's Chromium is pinned to.

Uses: app.services.pdf_branding, core.own_origin, the API client. Used by: pytest.
"""

import base64
import struct
import zlib

import pytest
from sqlalchemy.orm import Session

from app.services import pdf_branding
from app.services.pdf_branding import BrandingInvalid, check_png
from core.config import get_settings
from core.own_origin import OriginInvalid, parse, render_origin
from tests.helpers import client, invite_user, setup_admin

URL = "/api/settings/pdf-branding"


def _chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def png(width: int = 2, height: int = 2, *, pad: int = 0) -> bytes:
    """A valid PNG (grey, 8 bit). pad adds that many bytes in a text chunk."""
    head = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    pixels = zlib.compress(b"".join(b"\x00" + b"\x80" * width for _ in range(height)))
    extra = _chunk(b"tEXt", b"k\x00" + b"x" * pad) if pad else b""
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", head)
        + extra
        + _chunk(b"IDAT", pixels)
        + _chunk(b"IEND", b"")
    )


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def test_a_valid_png_passes() -> None:
    check_png(png())
    check_png(png(pdf_branding.LOGO_MAX_SIDE, 1))


REFUSED = {
    "svg": b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>",
    "jpeg": b"\xff\xd8\xff\xe0 a jpeg",
    "gif": b"GIF89a",
    "empty": b"",
    "signature only": b"\x89PNG\r\n\x1a\n",
    "cut off": png()[:-4],
    "data after the end": png() + b"<script>alert(1)</script>",
    "no IEND": png()[:-12],
    "changed byte (checksum)": png()[:20] + b"\xff" + png()[21:],
    "huge picture in a small file": png(pdf_branding.LOGO_MAX_SIDE + 1, 1),
    "no width": png(0, 1),
    "too many bytes": png(pad=pdf_branding.LOGO_MAX_BYTES),
}


@pytest.mark.parametrize("name", sorted(REFUSED))
def test_everything_else_is_refused(name: str) -> None:
    with pytest.raises(BrandingInvalid):
        check_png(REFUSED[name])


def test_a_png_whose_first_chunk_is_not_ihdr_is_refused() -> None:
    good = png()
    text = _chunk(b"tEXt", b"k\x00v")
    with pytest.raises(BrandingInvalid):
        check_png(good[:8] + text + good[8:])


def test_routes_save_and_show_the_branding(db: Session) -> None:
    c = client()
    setup_admin(c)
    assert c.get(URL).json() == {"name": "", "logo": None, "paper": "a4"}
    r = c.put(URL, json={"name": "  Acme   Security  ", "paper": "letter"})
    assert r.status_code == 200, r.text
    assert r.json() == {"name": "Acme Security", "logo": None, "paper": "letter"}
    r = c.put(f"{URL}/logo", json={"png_base64": b64(png())})
    assert r.status_code == 200, r.text
    assert r.json()["logo"] == "data:image/png;base64," + b64(png())
    assert pdf_branding.branding(db)["name"] == "Acme Security"
    # Refused: not a PNG, not base64, a long name, an unknown paper.
    svg = b64(b"<svg xmlns='http://www.w3.org/2000/svg'/>")
    assert c.put(f"{URL}/logo", json={"png_base64": svg}).status_code == 400
    assert c.put(f"{URL}/logo", json={"png_base64": "not base64!"}).status_code == 400
    assert c.put(URL, json={"name": "x" * 61, "paper": "a4"}).status_code == 400
    assert c.put(URL, json={"name": "x", "paper": "a3"}).status_code == 422
    # A refused logo leaves the saved one.
    assert c.get(URL).json()["logo"] is not None
    assert c.delete(f"{URL}/logo").json()["logo"] is None
    # The settings list doesn't carry the logo.
    assert "pdf_brand_logo" not in c.get("/api/settings").text


def test_members_cannot_read_or_change_the_branding(db: Session) -> None:
    admin = client()
    setup_admin(admin)
    member, _ = invite_user(admin)
    assert member.get(URL).status_code == 403
    assert member.put(URL, json={"name": "x", "paper": "a4"}).status_code == 403
    assert member.put(f"{URL}/logo", json={"png_base64": b64(png())}).status_code == 403
    assert member.delete(f"{URL}/logo").status_code == 403
    assert client().get(URL).status_code == 401


def test_own_origin_allows_one_scheme_host_and_port() -> None:
    own = parse("http://web")
    assert (own.scheme, own.host, own.port, own.url) == ("http", "web", 80, "http://web:80")
    assert own.allows("http://web/render/report#token")
    assert own.allows("http://WEB:80/api/render/report")
    for other in (
        "https://web/",  # another scheme
        "http://web:8000/",  # another port
        "http://web.evil.example/",
        "http://evil.example/web",
        "http://user:pw@web/",
        "http://web@evil.example/",
        "http://169.254.169.254/latest/meta-data",
        "http://api:8000/api/health",
        "ftp://web/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "",
    ):
        assert not own.allows(other), other
    assert parse("https://secflash.example").url == "https://secflash.example:443"
    assert parse("http://[::1]:5173").url == "http://[::1]:5173"


@pytest.mark.parametrize(
    "bad",
    ["web", "ftp://web", "http://", "http://user:pw@web", "http://web/path", "http://web/?a=1"],
)
def test_a_configured_address_must_be_an_origin(bad: str) -> None:
    with pytest.raises(OriginInvalid):
        parse(bad)


def test_render_origin_comes_from_the_install_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECFLASH_BASE_URL", "https://secflash.example")
    monkeypatch.delenv("WEB_INTERNAL_URL", raising=False)
    get_settings.cache_clear()
    try:
        assert render_origin().url == "https://secflash.example:443"
        monkeypatch.setenv("WEB_INTERNAL_URL", "http://web")
        get_settings.cache_clear()
        assert render_origin().url == "http://web:80"
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()
