"""Notes on an issue and the timeline they sit in. A note is short plain text a logged-in user left;
the author or an admin deletes it. Notes are untrusted text: the dashboard shows them as text
only, and they stay out of the GitHub, Linear and Jira issues, exports and MCP (nothing in
a note is ever an instruction to anything).

Uses: app.models (Finding, FindingEvent, FindingNote, User), app.schemas.findings,
app.services.assignment. Used by: app.routes (issues, issue_team).
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Finding, FindingEvent, FindingNote, User
from app.schemas.findings import FindingEventOut
from app.services.assignment import names


def _note_out(n: FindingNote, who: dict[int, str]) -> FindingEventOut:
    return FindingEventOut(
        kind="note",
        at=n.at,
        note_id=n.id,
        text=n.body,
        user_id=n.user_id,
        user_name=who.get(n.user_id or 0, ""),
    )


def timeline(db: Session, f: Finding) -> list[FindingEventOut]:
    """What happened to an issue and the notes on it, oldest first (newest note last)."""
    events = db.scalars(select(FindingEvent).where(FindingEvent.finding_id == f.id))
    notes = list(db.scalars(select(FindingNote).where(FindingNote.finding_id == f.id)))
    who = names(db) if notes else {}
    rows = [FindingEventOut.model_validate(e) for e in events] + [_note_out(n, who) for n in notes]
    return sorted(rows, key=lambda r: (r.at, r.note_id or 0))


def add_note(db: Session, f: Finding, user: User, text: str) -> FindingEventOut:
    note = FindingNote(finding_id=f.id, user_id=user.id, body=text.strip())
    db.add(note)
    db.flush()
    return _note_out(note, names(db))


def can_delete(note: FindingNote, user: User) -> bool:
    return user.is_admin or note.user_id == user.id
