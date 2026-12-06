"""A job's uploaded file: find it, check it is the file that was uploaded, unpack it, delete it.

take() is the only way a job reads an upload. The stored file is deleted before take() returns
or raises: it is read once, whatever happens next. The unpacked tree goes into a folder the
caller made and deletes in its own `finally`. done() marks the row once the scan's results are
saved; a job that fails leaves that to app.services.uploads.close_for_scan, when its scan closes.
Nothing from the upload is ever run, imported or installed.

Uses: app.services.uploads, app.models.Upload, worker.jobs.uploads.unpack, core.uploads.
Used by: worker.jobs (code_upload, build.run), worker.housekeeping (stale trees).
"""

import hashlib
import shutil
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.models import Upload
from app.services import uploads
from core.config import get_settings
from core.uploads import UploadRefused
from worker.jobs.base import JobContext, JobSkipped
from worker.jobs.uploads.unpack import Unpacked, unpack

PREFIX = "secflash-upload-"
STALE_SECONDS = 6 * 3600
GONE = (
    "The uploaded file is no longer there: it is deleted when its scan ends, or after 24 hours "
    "without one. Upload it again."
)
CHANGED = "The stored file is not the file that was uploaded. It was not read. Upload it again."


@dataclass
class Taken:
    upload: Upload
    tree: Unpacked
    # What `peek` read from the stored file before it was deleted.
    peeked: Any = None


def scratch() -> Path:
    path = Path(get_settings().data_dir) / "uploads-work"
    path.mkdir(parents=True, exist_ok=True)
    return path


def work_dir() -> Path:
    """A fresh folder for one job, readable by the worker's user only."""
    return Path(tempfile.mkdtemp(prefix=PREFIX, dir=scratch()))


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def take(
    ctx: JobContext,
    dest: Path,
    kinds: tuple[str, ...],
    *,
    single_top: bool,
    peek: Callable[[Path], Any] | None = None,
) -> Taken:
    """Unpack the job's upload into dest and delete the stored file. JobSkipped, in plain
    words, when there is nothing to read or the archive is refused. peek reads what isn't a
    file inside the archive (an APK's signing block) while the stored file still exists."""
    upload = ctx.db.get(Upload, int(ctx.job.payload.get("upload_id") or 0))
    if upload is None or upload.app_id != ctx.app.id or upload.kind not in kinds:
        raise JobSkipped(GONE)
    path = uploads.path_of(upload)
    try:
        if upload.deleted_at is not None or not path.is_file():
            raise JobSkipped(GONE)
        if path.stat().st_size != upload.size_bytes or _sha256(path) != upload.sha256:
            raise JobSkipped(CHANGED)
        peeked = peek(path) if peek is not None else None
        try:
            tree = unpack(path, dest, single_top=single_top)
        except UploadRefused as exc:
            raise JobSkipped(str(exc)) from exc
    finally:
        path.unlink(missing_ok=True)
    return Taken(upload, tree, peeked)


def done(ctx: JobContext, upload: Upload) -> None:
    """The scan read the file and saved what it found: say so on the row, in the job's own
    transaction, so a job that is rolled back doesn't claim it."""
    uploads.discard(ctx.db, upload, "scanned")


def clear_stale_trees() -> int:
    """Delete unpacked trees a killed worker left behind. A job's own tree is hours younger."""
    gone = 0
    for path in scratch().glob(PREFIX + "*"):
        try:
            if time.time() - path.stat().st_mtime > STALE_SECONDS:
                shutil.rmtree(path, ignore_errors=True)
                gone += 1
        except OSError:
            continue
    return gone
