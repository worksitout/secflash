"""Describe an httpx error without its URL. URLs can hold secrets (the Google API key in
?key=, a Telegram bot token in a webhook path), and error text ends up in check results,
job errors and logs.

Uses: httpx. Used by: worker.jobs.speed, worker.jobs.deliver.
"""

import httpx


def http_error_text(exc: httpx.HTTPError) -> str:
    try:
        host = exc.request.url.host
    except RuntimeError:  # error raised before a request existed
        host = "?"
    if isinstance(exc, httpx.HTTPStatusError):
        return f"HTTP {exc.response.status_code} from {host}"
    return f"{type(exc).__name__} talking to {host}"
