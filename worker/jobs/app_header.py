"""The app's custom request header for the checks that load its site (headers, page visit, exposed
files and Nuclei, ZAP, the load test, the RE checks): decrypted here, scoped to the app's own
origin (core.request_header.ScopedHeader), never logged. A value that can't be decrypted (the
install's key changed) is left out with a warning that names the app only.

Uses: app.security.crypto, core.request_header. Used by: worker.jobs (security.headers,
security.exposed, page_visit, zap, load_test, re_exposure.probe, re_exposure.static, save).
"""

import logging

from app.models import App
from app.security.crypto import decrypt
from core.request_header import ScopedHeader

log = logging.getLogger("secflash.app_header")


def header_for(app: App) -> ScopedHeader | None:
    name = getattr(app, "custom_header_name", None)
    enc = getattr(app, "custom_header_value_enc", None)
    if not name or not enc or not app.url:
        return None  # a repo-only app has no origin to send it to
    try:
        value = decrypt(enc)
    except ValueError:
        log.warning("app %s: its custom request header can't be decrypted; sent without it", app.id)
        return None
    return ScopedHeader(name, value, app.url)
