"""Branding for report PDFs (Settings → Advanced, admins only): the name and logo in the PDF's
header and the paper size. The logo is a PNG only: an SVG can carry scripts and outside links, and
the worker's Chromium renders whatever it is given. The file is checked chunk by chunk (signature,
IHDR first, sizes, checksums, IEND last, nothing after) and kept in the settings table as base64.
Without a name or logo the PDF shows SecFlash's own wordmark.

Uses: app.services.settings. Used by: app.routes.pdf_branding, app.services.report_pdf.
"""

import base64
import binascii
import struct
import zlib
from typing import Any

from sqlalchemy.orm import Session

from app.services.settings import get_setting, set_setting

NAME_KEY = "pdf_brand_name"
LOGO_KEY = "pdf_brand_logo"
PAPER_KEY = "pdf_paper"
NAME_MAX = 60
LOGO_MAX_BYTES = 200_000
LOGO_MAX_SIDE = 2000  # pixels, each way: a small file can still unpack into a huge picture
PAPERS = ("a4", "letter")
_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_DATA_URI = "data:image/png;base64,"


class BrandingInvalid(ValueError):
    """A name, logo or paper size that can't be saved; the message says why."""


def check_png(data: bytes) -> None:
    """Refuse anything that isn't one whole, small PNG."""
    if len(data) > LOGO_MAX_BYTES:
        raise BrandingInvalid(f"The logo is at most {LOGO_MAX_BYTES // 1000} KB.")
    if not data.startswith(_SIGNATURE):
        raise BrandingInvalid("The logo must be a PNG file.")
    pos, first, ended = len(_SIGNATURE), True, False
    while pos < len(data):
        if ended or pos + 12 > len(data):
            raise BrandingInvalid("The logo isn't a valid PNG file.")
        (length,) = struct.unpack(">I", data[pos : pos + 4])
        kind = data[pos + 4 : pos + 8]
        end = pos + 12 + length
        if end > len(data):
            raise BrandingInvalid("The logo isn't a valid PNG file.")
        body = data[pos + 8 : end - 4]
        if struct.pack(">I", zlib.crc32(kind + body)) != data[end - 4 : end]:
            raise BrandingInvalid("The logo isn't a valid PNG file.")
        if first:
            if kind != b"IHDR" or length != 13:
                raise BrandingInvalid("The logo isn't a valid PNG file.")
            width, height = struct.unpack(">II", body[:8])
            if not (0 < width <= LOGO_MAX_SIDE and 0 < height <= LOGO_MAX_SIDE):
                raise BrandingInvalid(
                    f"The logo is at most {LOGO_MAX_SIDE} by {LOGO_MAX_SIDE} pixels."
                )
            first = False
        ended = kind == b"IEND"
        pos = end
    if not ended:
        raise BrandingInvalid("The logo isn't a valid PNG file.")


def set_logo(db: Session, png_base64: str) -> None:
    try:
        data = base64.b64decode(png_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BrandingInvalid("The logo must be a PNG file.") from exc
    check_png(data)
    set_setting(db, LOGO_KEY, base64.b64encode(data).decode("ascii"))


def clear_logo(db: Session) -> None:
    set_setting(db, LOGO_KEY, "")


def set_details(db: Session, name: str, paper: str) -> None:
    name = " ".join(name.split())
    if len(name) > NAME_MAX:
        raise BrandingInvalid(f"The name is at most {NAME_MAX} characters.")
    if paper not in PAPERS:
        raise BrandingInvalid("Paper is a4 or letter.")
    set_setting(db, NAME_KEY, name)
    set_setting(db, PAPER_KEY, paper)


def paper(db: Session) -> str:
    saved = get_setting(db, PAPER_KEY)
    return saved if saved in PAPERS else PAPERS[0]


def branding(db: Session) -> dict[str, Any]:
    """{"name", "logo" (a PNG data URI or None), "paper"}: empty name and no logo mean SecFlash's
    own wordmark."""
    logo = get_setting(db, LOGO_KEY)
    return {
        "name": get_setting(db, NAME_KEY),
        "logo": _DATA_URI + logo if logo else None,
        "paper": paper(db),
    }
