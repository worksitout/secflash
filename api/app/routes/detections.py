"""Detections for Monitoring: what the host watch saw change on the box in the last 30 days, with
how the watch is doing, and Mark as expected for one detection. Anyone logged in may read and
mark, as with issues; each mark goes to Activity with the person. Nothing here starts work.

Uses: app.schemas.detections, app.services (detections, events). Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import Detection, User
from app.schemas.detections import DetectionList, ExpectedBody
from app.services import detections
from app.services.events import log_event
from app.services.expected_items import detection_scope

router = APIRouter(prefix="/api/detections", tags=["detections"])


@router.get("", response_model=DetectionList)
def read_detections(
    db: Session = Depends(get_db), _: User = Depends(current_user)
) -> dict[str, Any]:
    return {"state": detections.state(db), "items": detections.listing(db)}


@router.post("/{detection_id}/expected")
def set_expected(
    detection_id: int,
    body: ExpectedBody,
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, bool]:
    row = db.get(Detection, detection_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such detection")
    detections.set_expected(db, row, body.expected)
    kind, verb = (
        ("result_marked_expected", "marked expected")
        if body.expected
        else ("result_brought_back", "brought back")
    )
    data = {
        "scope": detection_scope(row.server_id),
        "check_id": row.check_id,
        "location": row.location,
    }
    log_event(db, kind, f"Detection {row.title} {verb}", actor="user", data=data)
    db.commit()
    return {"expected": body.expected}
