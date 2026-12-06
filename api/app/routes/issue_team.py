"""Working issues together: the people an issue can go to (id and name, never email), assign or
unassign one issue, and the notes on an issue. Any logged-in user does all of it; a note is deleted
by its author or an admin. Mounted before the issues router so /api/issues/people isn't read as an
issue id.

Uses: app.models, app.services (assignment, issue_notes, events), app.schemas.findings.
Used by: app.main.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import Finding, FindingNote, User
from app.schemas.findings import AssigneeIn, FindingEventOut, NoteIn, Person
from app.services.assignment import AssignRefused, assign_many, names
from app.services.events import log_event
from app.services.issue_notes import add_note, can_delete

router = APIRouter(prefix="/api/issues", tags=["issues"])


def _issue(db: Session, finding_id: int) -> Finding:
    f = db.get(Finding, finding_id)
    if f is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such issue")
    return f


@router.get("/people", response_model=list[Person])
def people(db: Session = Depends(get_db), _: User = Depends(current_user)) -> list[Person]:
    """Everyone on this install who can be given an issue."""
    return [Person(id=i, name=n) for i, n in names(db).items()]


@router.put("/{finding_id}/assignee", response_model=Person | None)
def set_assignee(
    finding_id: int,
    body: AssigneeIn,
    db: Session = Depends(get_db),
    me: User = Depends(current_user),
) -> Person | None:
    """Give the issue to a person, or with user_id null take it back."""
    f = _issue(db, finding_id)
    try:
        assign_many(db, [f], body.user_id, me)
    except AssignRefused as exc:
        raise HTTPException(422, str(exc)) from exc
    db.commit()
    if body.user_id is None:
        return None
    return Person(id=body.user_id, name=names(db)[body.user_id])


@router.post("/{finding_id}/notes", response_model=FindingEventOut, status_code=201)
def create_note(
    finding_id: int,
    body: NoteIn,
    db: Session = Depends(get_db),
    me: User = Depends(current_user),
) -> FindingEventOut:
    f = _issue(db, finding_id)
    if not body.text.strip():
        raise HTTPException(422, "write something")
    out = add_note(db, f, me, body.text)
    log_event(db, "issue_noted", f.title, app_id=f.app_id, actor="user", data={"finding_id": f.id})
    db.commit()
    return out


@router.delete("/{finding_id}/notes/{note_id}", status_code=204)
def delete_note(
    finding_id: int,
    note_id: int,
    db: Session = Depends(get_db),
    me: User = Depends(current_user),
) -> None:
    note = db.get(FindingNote, note_id)
    if note is None or note.finding_id != finding_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such note")
    if not can_delete(note, me):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "only the author or an admin can delete it")
    db.delete(note)
    db.commit()
