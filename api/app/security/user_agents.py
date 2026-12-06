"""Turns a browser's User-Agent header into "Firefox on Windows" for the session list. A few plain
patterns for the common browsers and systems, no library; anything else is "Unknown browser" /
"unknown system". Only for showing people their sessions, never for a security decision.

Uses: re. Used by: app.routes.sessions.
"""

import re

# Order matters: Edge and Opera say "Chrome" too, Chrome says "Safari".
_BROWSERS = (
    (r"Edg(?:e|A|iOS)?/", "Edge"),
    (r"OPR/|Opera", "Opera"),
    (r"Vivaldi/", "Vivaldi"),
    (r"SamsungBrowser/", "Samsung Internet"),
    (r"Firefox/|FxiOS/", "Firefox"),
    (r"Chrome/|CriOS/|Chromium/", "Chrome"),
    (r"Safari/", "Safari"),
    (r"curl/", "curl"),
)
_SYSTEMS = (
    (r"Windows", "Windows"),
    (r"iPhone|iPad|iOS", "iOS"),
    (r"Android", "Android"),
    (r"Mac OS X|Macintosh", "macOS"),
    (r"CrOS", "ChromeOS"),
    (r"Linux", "Linux"),
)


def describe(agent: str) -> tuple[str, str]:
    """(browser, system) for a User-Agent header."""
    browser = next((name for pat, name in _BROWSERS if re.search(pat, agent)), "Unknown browser")
    system = next((name for pat, name in _SYSTEMS if re.search(pat, agent)), "unknown system")
    return browser, system
