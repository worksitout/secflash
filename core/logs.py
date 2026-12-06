"""Keeps keys out of the logs (rule 4). httpx logs every request's full URL at INFO, and PageSpeed
keys and secret webhook addresses travel in URLs, so its loggers stay at WARNING in every process.
uvicorn's access log names every path the api answered, and a heartbeat's ping address and an
app's deploy hook carry their token in the path, so that part is replaced before it is written.

Uses: logging, re. Used by: worker.main, worker.light, app.main.
"""

import logging
import re

_URL_LOGGERS = ("httpx", "httpcore")
# The token part of the paths that carry one: /api/hb/<token>[/start|/fail], and
# /api/hooks/deploy/<app id>/<token>.
_SECRET_PATH = re.compile(r"^(/api/hb/|/api/hooks/deploy/\d+/)[^/?]+")
HIDDEN = "[token]"


def quiet_http_clients() -> None:
    """Stop the HTTP clients logging the URLs they call."""
    for name in _URL_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


def setup_worker_logging() -> None:
    """The workers' log setup: INFO to stderr, without the URLs."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    quiet_http_clients()


class _HideSecretPaths(logging.Filter):
    """uvicorn's access record holds (client, method, path, version, status) in its args."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            path = _SECRET_PATH.sub(lambda m: m.group(1) + HIDDEN, args[2])
            record.args = (*args[:2], path, *args[3:])
        return True


def hide_secret_paths() -> None:
    """Hide the tokens in ping and deploy hook paths from uvicorn's access log."""
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _HideSecretPaths) for f in access.filters):
        access.addFilter(_HideSecretPaths())
