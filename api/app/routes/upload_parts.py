"""Upload a file to scan in parts, for files too large for one request (app.services.upload_parts).
The single-request POST /api/uploads stays as it is; the dashboard uses this for large files.

POST /api/uploads/parts opens an upload: the same query as POST /api/uploads plus the file's
size. It runs the checks that need no bytes and answers with an upload id and the part size.
PUT /api/uploads/parts/{id}?offset=N takes one part as the raw request body, written to disk
chunk by chunk. The part that completes the file answers 201 with the upload, accepted exactly
as a single-request upload is. DELETE /api/uploads/parts/{id} stops an upload.
Signed-in people only, each for their own uploads; there is no MCP tool for it.

Uses: app.services (upload_parts, uploads), app.routes.uploads (UploadOut, the pre-checks),
core.uploads, app.deps. Used by: app.main.
"""

from datetime import datetime
from pathlib import Path as FilePath
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import current_user
from app.models import UploadSession, User
from app.routes.uploads import UploadOut, _precheck
from app.services import upload_parts as parts
from app.services import uploads
from core.uploads import ZIP_MAGIC

router = APIRouter(tags=["uploads"])
UPLOAD_ID = Path(pattern="^[0-9a-f]{32}$", description="The id POST /api/uploads/parts gave")


class PartsStarted(BaseModel):
    upload_id: str
    # How many bytes to send per part (the last one is what is left).
    part_bytes: int
    # When the upload lapses if no part arrives; each part moves it on.
    expires_at: datetime


class PartOut(BaseModel):
    # Bytes on the server so far: where the next part starts.
    received: int
    # The accepted upload, once the last part is in.
    upload: UploadOut | None = None


@router.post("/api/uploads/parts", response_model=PartsStarted, status_code=201)
def start_parts(
    kind: Literal["repo_zip", "build"] = Query(description="What the file is"),
    filename: str = Query(max_length=300, description="The file's own name, shown back"),
    size: int = Query(ge=1, description="The whole file's size in bytes"),
    app_id: int | None = Query(default=None, description="A newer file for this app"),
    name: str = Query(default="", max_length=255, description="The new app's name"),
    project_id: int | None = Query(default=None, description="The new app's project"),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> PartsStarted:
    try:
        _precheck(db, app_id, kind, size)
        row = parts.start(
            db,
            user,
            wanted=kind,
            filename=filename,
            size=size,
            app_id=app_id,
            name=name,
            project_id=project_id,
        )
    except uploads.UploadError as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    return PartsStarted(upload_id=row.id, part_bytes=parts.PART_BYTES, expires_at=row.expires_at)


async def _write(request: Request, path: FilePath, row: UploadSession) -> int:
    """Append the request body to the file at the byte the upload has reached, and return how
    many bytes arrived. Whatever an earlier, broken-off part left behind is cut away first."""
    start = row.received_bytes
    room = min(parts.PART_MAX, row.total_bytes - start)
    size = 0
    with path.open("r+b") as out:
        out.seek(start)
        out.truncate()
        async for chunk in request.stream():
            if start + size < len(ZIP_MAGIC):
                head = ZIP_MAGIC[start + size : start + size + len(chunk)]
                if chunk[: len(head)] != head:
                    raise uploads.UploadError("This file is not a zip archive.")
            size += len(chunk)
            if size > room:
                if start + size > row.total_bytes:
                    raise uploads.UploadError("More arrived than the file's size.", 413)
                raise uploads.UploadError("This part is too large.", 413)
            await run_in_threadpool(out.write, chunk)
    if size == 0:
        raise uploads.UploadError("No bytes arrived.")
    return size


@router.put("/api/uploads/parts/{upload_id}", response_model=PartOut)
async def send_part(
    request: Request,
    response: Response,
    upload_id: str = UPLOAD_ID,
    offset: int = Query(ge=0, description="The byte of the file this part starts at"),
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> PartOut:
    try:
        row = await run_in_threadpool(parts.open_for_part, db, upload_id, user, offset)
        try:
            size = await _write(request, parts.path_of(row.id), row)
        except uploads.UploadError:
            await run_in_threadpool(parts.discard, db, row)
            raise
        except BaseException:
            db.rollback()  # the connection broke off: the next try starts this part again
            raise
        upload = await run_in_threadpool(parts.part_done, db, row, size, user)
    except uploads.UploadError as exc:
        raise HTTPException(exc.status, str(exc)) from exc
    if upload is None:
        return PartOut(received=row.received_bytes)
    response.status_code = 201
    return PartOut(received=upload.size_bytes, upload=UploadOut.model_validate(upload))


@router.delete("/api/uploads/parts/{upload_id}", status_code=204)
def stop_parts(
    upload_id: str = UPLOAD_ID,
    db: Session = Depends(get_db),
    user: User = Depends(current_user),
) -> None:
    parts.abort(db, upload_id, user)
