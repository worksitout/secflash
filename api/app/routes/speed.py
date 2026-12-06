"""Speed page data: per tested page, the newest lab result and its history for one device (mobile
unless ?strategy=desktop), plus CrUX. The pages are the saved key pages, then any other page the
newest speed test measured (picked in the New scan pop-up). Also the pop-up's page list.

Uses: app.models.SpeedRun, app.services (check_results, speed_pages).
Used by: app.main.
"""

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import SpeedRun, User
from app.routes.apps import get_app
from app.schemas.apps import SpeedPagesOut
from app.services.check_results import latest_result
from app.services.speed_pages import speed_page_options

router = APIRouter(tags=["speed"])


def _run(r: SpeedRun) -> dict[str, Any]:
    return {
        "at": r.at.isoformat(),
        "scan_id": r.scan_id,
        "score": r.score,
        "lcp_ms": r.lcp_ms,
        "fcp_ms": r.fcp_ms,
        "tbt_ms": r.tbt_ms,
        "cls": r.cls,
        "si_ms": r.si_ms,
        "total_bytes": r.total_bytes,
    }


@router.get("/api/apps/{app_id}/speed")
def app_speed(
    app_id: int,
    history: int = Query(default=30, le=365),
    strategy: str = Query(default="mobile", pattern="^(mobile|desktop)$"),
    db: Session = Depends(get_db),
    _: User = Depends(current_user),
) -> dict[str, Any]:
    app = get_app(db, app_id)
    last = latest_result(db, app.id, "speed")
    data = last.data if last else {}
    tested = [str(p.get("url")) for p in data.get("pages") or [] if p.get("url")]
    pages = []
    for page in dict.fromkeys([p.url for p in app.pages] + tested):
        runs = list(
            db.scalars(
                select(SpeedRun)
                .where(
                    SpeedRun.app_id == app.id,
                    SpeedRun.page_url == page,
                    SpeedRun.strategy == strategy,
                )
                .order_by(SpeedRun.at.desc())
                .limit(history)
            )
        )
        latest = runs[0] if runs else None
        pages.append(
            {
                "url": page,
                "latest": {**_run(latest), **latest.details} if latest else None,
                "history": [_run(r) for r in reversed(runs)],
            }
        )
    crux = (data.get("crux_by_device") or {}).get(strategy) if "crux_by_device" in data else None
    return {
        "strategy": strategy,
        "pages": pages,
        "crux": crux if crux is not None else data.get("crux"),
        "skipped": data.get("skipped"),
        "errors": data.get("errors", []),
        "checked_at": last.at.isoformat() if last else None,
    }


@router.get("/api/apps/{app_id}/speed/pages", response_model=SpeedPagesOut)
def speed_pages(
    app_id: int, db: Session = Depends(get_db), _: User = Depends(current_user)
) -> SpeedPagesOut:
    """The pages the New scan pop-up offers for the speed test: the saved pages, then pages found
    from the sitemap and the home page's links (a few GETs through the SSRF guard, nothing
    stored), inside the scan scope, legal pages marked, at most 20."""
    app = get_app(db, app_id)
    options = speed_page_options(app)
    return SpeedPagesOut.model_validate(options)
