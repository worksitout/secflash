"""The words of every alert: today's default per (kind, variant) from app.services.
alert_text_defaults, replaced by an admin's own title or message where one is saved (Alerts →
Message text). Callers pass the kind, the variant and the facts; render() fills the template.
Filling is plain {name} substitution in one pass, never str.format: a value is put in as it is
and never read as a template, "{{" and "}}" write a brace, and only the entry's own placeholders
exist. Saved text is checked on save (known placeholders only, the required ones kept, no lone
braces, a one-line title of at most TITLE_MAX characters, a message of at most MESSAGE_MAX); a
saved text that no longer fits its entry (a placeholder renamed in an update) falls back to the
default. Stored as one JSON setting (SETTING), only the fields that differ from the default.
The link into SecFlash that delivery adds at the end is not part of these texts.
Uses: app.services (alert_text_defaults, settings), app.services.alert_topics (groups, lazily).
Used by: app.services (alerts, alert_followup, alert_tests, domain_names_alert, mcp_approvals,
newer_images, server_audits), app.routes.alert_texts, worker.jobs (alert senders, followup).
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from app.services.alert_text_defaults import ENTRIES, Entry
from app.services.settings import get_setting, set_setting

SETTING = "alert_texts"
TITLE_MAX = 150
MESSAGE_MAX = 1000
BY_ID: dict[str, Entry] = {e.id: e for e in ENTRIES}
# Alert kinds made outside ALL_KINDS that have texts here; grouped last on the tab.
OWN_GROUP = ("followups", "Tests and reminders")
_TOKEN = re.compile(r"\{\{|\}\}|\{([^{}]*)\}|[{}]")
# A title is one line: it is an email's subject and a push message's heading.
_TITLE_BAD = re.compile(r"[\x00-\x1f\x7f]")
_MESSAGE_BAD = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")  # tabs and new lines are fine


class TextInvalid(ValueError):
    """Text that can't be saved; the message says why in plain words."""


def _pieces(text: str) -> list[tuple[str, bool]]:
    """The text as (literal, False) and (placeholder name, True) pieces. Raises TextInvalid for a
    brace that is neither doubled nor part of a {name}."""
    out: list[tuple[str, bool]] = []
    at = 0
    for m in _TOKEN.finditer(text):
        if m.start() > at:
            out.append((text[at : m.start()], False))
        token = m.group(0)
        if token in ("{{", "}}"):
            out.append((token[0], False))
        elif token in ("{", "}"):
            raise TextInvalid(
                f"A single {token} can't be saved. Write {token}{token} for the brace itself."
            )
        else:
            out.append((m.group(1), True))
        at = m.end()
    if at < len(text):
        out.append((text[at:], False))
    return out


def placeholders(text: str) -> list[str]:
    return [piece for piece, is_name in _pieces(text) if is_name]


def fill(text: str, values: Mapping[str, object]) -> str:
    """The text with each {name} replaced by its value, in one pass."""
    return "".join(str(values.get(p, "")) if is_name else p for p, is_name in _pieces(text))


def _problem(entry: Entry, title: str, message: str) -> str:
    """What is wrong with this title and message for this entry, or ""."""
    if not title.strip():
        return "The title can't be empty."
    if len(title) > TITLE_MAX:
        return f"The title is {len(title)} characters; the most is {TITLE_MAX}."
    if len(message) > MESSAGE_MAX:
        return f"The message is {len(message)} characters; the most is {MESSAGE_MAX}."
    if _TITLE_BAD.search(title):
        return "The title must be one line."
    if _MESSAGE_BAD.search(message):
        return "The message has a control character in it."
    try:
        used = placeholders(title) + placeholders(message)
    except TextInvalid as exc:
        return str(exc)
    for name in used:
        if name not in entry.sample:
            known = ", ".join(f"{{{n}}}" for n in entry.sample) or "none"
            return f"Unknown placeholder {{{name}}}. This message can use: {known}."
    for name in entry.required:
        if name not in used:
            return f"{{{name}}} must stay in the title or the message."
    return ""


@dataclass(frozen=True)
class Texts:
    """The saved texts, read once: {entry id: {"title": ..., "message": ...}}, each field only
    where it differs from the default."""

    saved: Mapping[str, Mapping[str, str]]

    def current(self, entry: Entry) -> tuple[str, str]:
        """The title and message templates in use: the saved ones, or the default when there is
        none or the saved one no longer fits the entry."""
        own = self.saved.get(entry.id) or {}
        title = own.get("title", entry.title)
        message = own.get("message", entry.message)
        if (title, message) != (entry.title, entry.message) and _problem(entry, title, message):
            return entry.title, entry.message
        return title, message

    def render(self, kind: str, variant: str = "", /, **values: object) -> tuple[str, str]:
        """The alert's title and message. A value left out reads as empty. Raises KeyError for a
        (kind, variant) with no entry: every alert text is listed."""
        entry = BY_ID[f"{kind}.{variant}" if variant else kind]
        title, message = self.current(entry)
        return fill(title, values).strip(), fill(message, values).strip()


DEFAULTS = Texts({})


def _read(db: Session) -> dict[str, dict[str, str]]:
    raw = get_setting(db, SETTING)
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, dict[str, str]] = {}
    for key, own in data.items():
        if key in BY_ID and isinstance(own, dict):
            fields = {f: v for f, v in own.items() if f in ("title", "message")}
            out[key] = {f: v for f, v in fields.items() if isinstance(v, str)}
    return out


def texts(db: Session) -> Texts:
    return Texts(_read(db))


def render(db: Session, kind: str, variant: str = "", /, **values: object) -> tuple[str, str]:
    """The title and message for one alert, with the admin's text where one is saved."""
    return texts(db).render(kind, variant, **values)


def _write(db: Session, saved: Mapping[str, Mapping[str, str]]) -> None:
    kept = {k: dict(v) for k, v in saved.items() if v}
    set_setting(db, SETTING, json.dumps(kept, sort_keys=True) if kept else "")


def save(db: Session, entry_id: str, title: str, message: str) -> bool:
    """Save an admin's title and message for one entry (TextInvalid says what's wrong). Text
    equal to the default is stored as no text. Returns whether anything changed."""
    entry = BY_ID.get(entry_id)
    if entry is None:
        raise TextInvalid(f"No alert message {entry_id!r}.")
    title = title.strip()
    message = message.strip()
    problem = _problem(entry, title, message)
    if problem:
        raise TextInvalid(problem)
    saved = _read(db)
    before = texts(db).current(entry)
    own = {}
    if title != entry.title:
        own["title"] = title
    if message != entry.message:
        own["message"] = message
    saved[entry_id] = own
    _write(db, saved)
    return before != (title, message)


def reset(db: Session, entry_id: str) -> bool:
    """One entry back to its default. Returns whether it had its own text."""
    if entry_id not in BY_ID:
        raise TextInvalid(f"No alert message {entry_id!r}.")
    saved = _read(db)
    had = bool(saved.pop(entry_id, None))
    _write(db, saved)
    return had


def reset_all(db: Session) -> int:
    """Every entry back to its default. Returns how many had their own text."""
    count = sum(1 for own in _read(db).values() if own)
    set_setting(db, SETTING, "")
    return count


def overview(db: Session) -> dict[str, Any]:
    """Every message, grouped as What to alert on groups its kind (a split kind under its first
    group): name, default and current title and message, the placeholders with sample values,
    the required ones and a preview of the current text filled with the samples."""
    from app.services.alert_topics import GROUPS  # alert_topics imports alerts, which imports this

    group_of: dict[str, tuple[str, str]] = {}
    for group_id, label, topics in GROUPS:
        for topic in topics:
            group_of.setdefault(topic.kind, (group_id, label))
    current = texts(db)
    groups: dict[str, dict[str, Any]] = {}
    for entry in ENTRIES:
        group_id, label = group_of.get(entry.kind, OWN_GROUP)
        group = groups.setdefault(group_id, {"id": group_id, "label": label, "messages": []})
        title, message = current.current(entry)
        preview = current.render(entry.kind, entry.variant, **entry.sample)
        group["messages"].append(
            {
                "id": entry.id,
                "kind": entry.kind,
                "variant": entry.variant,
                "name": entry.name,
                "title": title,
                "message": message,
                "default_title": entry.title,
                "default_message": entry.message,
                "placeholders": [{"name": k, "sample": v} for k, v in entry.sample.items()],
                "required": list(entry.required),
                "preview_title": preview[0],
                "preview_message": preview[1],
                "custom": (title, message) != (entry.title, entry.message),
            }
        )
    order = [g for g, _, _ in GROUPS] + [OWN_GROUP[0]]
    return {
        "title_max": TITLE_MAX,
        "message_max": MESSAGE_MAX,
        "groups": [groups[g] for g in order if g in groups],
    }
