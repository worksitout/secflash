"""Counts the kinds of personal data in an answer's text: email addresses, phone numbers, IBANs,
login tokens (JWTs) and IP addresses. Only the kind and how many are kept;
the values themselves are dropped here.
Uses: the standard library. Used by: worker.jobs.access (record, verdict).
"""

import re

MAX_TEXT = 1_000_000
FILE_ENDINGS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "js", "css", "woff", "woff2", "map"}
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.([A-Za-z]{2,})")
# International form only (+34 600 123 456): bare digit runs are IDs and prices far more often.
_PHONE = re.compile(r"(?<![\w+])\+\d{1,3}[ .-]?(?:\(?\d{1,4}\)?[ .-]?){2,5}\d{2,4}(?!\w)")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_IPV4 = re.compile(
    r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"
)
_VERSION_BEFORE = re.compile(r"(?:version|v|ver)[\"'=:\s]*$", re.I)


def _emails(text: str) -> int:
    return len(
        {
            m.group(0).lower()
            for m in _EMAIL.finditer(text)
            if m.group(1).lower() not in FILE_ENDINGS
        }
    )


def _ips(text: str) -> int:
    found = set()
    for m in _IPV4.finditer(text):
        if m.group(0) in ("0.0.0.0", "127.0.0.1"):  # noqa: S104 (a text match, not a bind)
            continue
        if _VERSION_BEFORE.search(text[max(0, m.start() - 12) : m.start()]):
            continue  # "version": "1.2.3.4" is a version number
        found.add(m.group(0))
    return len(found)


def kinds(text: str) -> dict[str, int]:
    """Kind of personal data -> how many different values of it the text holds. Empty kinds are
    left out."""
    text = text[:MAX_TEXT]
    counts = {
        "email": _emails(text),
        "phone": len(set(_PHONE.findall(text))),
        "iban": len(set(_IBAN.findall(text))),
        "token": len(set(_JWT.findall(text))),
        "ip": _ips(text),
    }
    return {kind: n for kind, n in counts.items() if n}
