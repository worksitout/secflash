"""Who works an issue. One assignee per issue, any logged-in user assigns or unassigns, alone or
in bulk. Someone assigned by somebody else is told once through an in-app alert that only they see
(Alert.user_id; the alert system sends to every channel for the whole install, so this alert never
goes out). People are named by the name they set under Account, else "User <id>": never by email.

Uses: app.models (Alert, Finding, User), app.services (actor, events).
Used by: app.services.issue_status, app.routes.issues.
"""

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Alert, Finding, User
from app.services.actor import person_name
from app.services.events import log_event


class AssignRefused(Exception):
    pass


def names(db: Session) -> dict[int, str]:
    """Everyone on this install by id."""
    return {u.id: person_name(u) for u in db.scalars(select(User).order_by(User.id))}


def assign_many(
    db: Session, rows: list[Finding], assignee_id: int | None, by: User | None
) -> list[Finding]:
    """Set (or with None, clear) the assignee of these issues. Returns the ones that changed.
    One Activity entry for the lot, and one in-app alert for the assignee when somebody else did
    it. Raises AssignRefused for a person that isn't on this install."""
    target = db.get(User, assignee_id) if assignee_id is not None else None
    if assignee_id is not None and target is None:
        raise AssignRefused("no such person")
    changed = [f for f in rows if f.assignee_id != assignee_id]
    if not changed:
        return []
    for f in changed:
        f.assignee_id = assignee_id
    apps = {f.app_id for f in changed}
    app_id = apps.pop() if len(apps) == 1 else None
    what = changed[0].title if len(changed) == 1 else f"{len(changed)} issues"
    verb = "unassigned" if target is None else f"assigned to {person_name(target)}"
    log_event(
        db,
        "issue_unassigned" if target is None else "issue_assigned",
        f"{what} {verb}",
        app_id=app_id,
        actor="user",
        data={"finding_ids": [f.id for f in changed], "assignee_id": assignee_id},
    )
    if target is not None and (by is None or target.id != by.id):
        who = person_name(by) if by else "Someone"
        db.add(
            Alert(
                kind="issue_assigned",
                title=f"{who} assigned you {what}"[:500],
                app_id=app_id,
                finding_id=changed[0].id,
                finding_ids=[f.id for f in changed],
                user_id=target.id,
                delivery={},
            )
        )
    return changed
