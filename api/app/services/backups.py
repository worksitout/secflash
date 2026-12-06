"""Backup files made by SecFlash itself (Settings → General → Backups): the backup password, the
folder the files live in, the list, asking for one now, the nightly one, and how many are kept.

Files are .sfbk (core.backup_format) in one folder (core.config backup_dir, a volume the api and
both workers mount) with a subfolder per kind: manual (made with "Back up now", newest 5 kept)
and nightly (one a night once a password is set, newest 7 kept). The password is a setting of
its own, stored encrypted like every other secret, written by its own route and never read back
by the API. Nothing is made in a request: the worker's job does it (worker.jobs.backup). The
last good nightly file's time is kept so the Server page's backup watch counts it (with_local).

Uses: app.models (Job, Setting), app.services.settings, app.security.passwords,
core.backup_format, core.config, worker.queue.
Used by: app.routes.backups, worker.jobs.backup, worker.jobs.server (watch, verify), worker.main,
worker.scheduling, worker.light.
"""

import contextlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import Job, User
from app.security.passwords import verify_password
from app.services.settings import get_setting, is_set, set_setting
from core.backup_format import MIN_PASSWORD, SUFFIX
from core.config import get_settings

KIND = "backup"
Kind = Literal["manual", "nightly"]
KINDS: tuple[Kind, ...] = ("manual", "nightly")
KEEP: dict[str, int] = {"manual": 5, "nightly": 7}
MAX_PASSWORD = 200
# Their own route only: these keys aren't in the settings the dashboard may write or show.
PASSWORD_KEY = "backup_password"  # noqa: S105 (the setting's name)
RESULT_KEY = "backup_last_result"
NIGHTLY_DAY_KEY = "backup_nightly_day"
NIGHTLY_OK_KEY = "backup_nightly_last_ok"
# The nightly file is made at the first look after this hour (UTC).
NIGHTLY_HOUR = 2
_LOCK = 0x5EC_BAC0
_NAME = re.compile(r"^secflash-backup-\d{4}-\d{2}-\d{2}-\d{4}(?:-\d{1,3})?\.sfbk$")
PART = ".part"


class BackupRefused(ValueError):
    """Why a backup can't be asked for or a password can't be saved, in plain words."""


@dataclass(frozen=True)
class BackupFile:
    kind: Kind
    name: str
    size: int
    created_at: datetime


def folder(kind: str) -> Path:
    """The folder for one kind of file, made if missing. The api (one user) lists and deletes
    what the worker (another) writes, so the folders are open to both, like the uploads one."""
    if kind not in KINDS:
        raise ValueError("not a backup kind")
    path = Path(get_settings().backup_dir) / kind
    if not path.is_dir():
        path.mkdir(parents=True, exist_ok=True)
        # Two container users share it, and the files in it are encrypted.
        with contextlib.suppress(OSError):
            path.chmod(0o777)  # noqa: S103
    return path


def file_name(now: datetime) -> str:
    return f"secflash-backup-{now.astimezone(UTC):%Y-%m-%d-%H%M}{SUFFIX}"


def free_name(kind: str, now: datetime) -> str:
    """A name for a file made now that no file of this kind has yet (two in one minute)."""
    base = file_name(now)
    taken = {p.name for p in folder(kind).iterdir()}
    if base not in taken:
        return base
    stem = base[: -len(SUFFIX)]
    for n in range(2, 1000):
        name = f"{stem}-{n}{SUFFIX}"
        if name not in taken:
            return name
    raise BackupRefused("Too many backups were made this minute.")


def path_of(kind: str, name: str) -> Path | None:
    """The file with this name, or None. Only names SecFlash gives its own files are looked up,
    so a name can never point outside the folder."""
    if kind not in KINDS or not _NAME.match(name):
        return None
    path = folder(kind) / name
    return path if path.is_file() else None


def list_files() -> list[BackupFile]:
    """Every finished backup file, newest first."""
    out: list[BackupFile] = []
    for kind in KINDS:
        try:
            entries = list(folder(kind).iterdir())
        except OSError:
            continue
        for path in entries:
            if not _NAME.match(path.name):
                continue
            try:
                stat = path.stat()
            except OSError:
                continue
            made = datetime.fromtimestamp(stat.st_mtime, UTC)
            out.append(BackupFile(kind, path.name, stat.st_size, made))
    return sorted(out, key=lambda f: (f.created_at, f.name), reverse=True)


def delete_file(kind: str, name: str) -> bool:
    path = path_of(kind, name)
    if path is None:
        return False
    path.unlink(missing_ok=True)
    return True


def prune(kind: str) -> list[str]:
    """Delete all but the newest files of this kind, and half-written files a stopped worker
    left. Returns the names deleted."""
    mine = [f for f in list_files() if f.kind == kind]
    gone = []
    for old in mine[KEEP[kind] :]:
        if delete_file(kind, old.name):
            gone.append(old.name)
    for path in folder(kind).glob(f"*{PART}"):
        path.unlink(missing_ok=True)
    return gone


def password_set(db: Session) -> bool:
    return is_set(db, PASSWORD_KEY)


def password(db: Session) -> str:
    """The backup password, for the worker's job only. Never logged or returned."""
    return get_setting(db, PASSWORD_KEY)


def save_password(db: Session, value: str, user: User) -> None:
    if len(value) < MIN_PASSWORD:
        raise BackupRefused(f"The backup password is at least {MIN_PASSWORD} characters.")
    if len(value) > MAX_PASSWORD:
        raise BackupRefused(f"The backup password is at most {MAX_PASSWORD} characters.")
    # Browsers fill the saved login password into password fields, even with autocomplete off.
    if verify_password(user.password_hash, value):
        raise BackupRefused(
            "That's your SecFlash login password. Pick another one for backups: your browser "
            "probably filled it in."
        )
    set_setting(db, PASSWORD_KEY, value, secret=True)


def waiting(db: Session) -> Job | None:
    """The backup that is queued or being made, if any."""
    q = select(Job).where(Job.kind == KIND, Job.status.in_(("queued", "running")))
    return db.scalar(q.order_by(Job.id).limit(1))


def request_backup(db: Session, kind: Kind = "manual", *, user_id: int | None = None) -> Job:
    """Queue one backup. Asking while one is waiting or being made returns that one."""
    from worker.queue import enqueue  # avoid an import cycle at module load

    if not password_set(db):
        raise BackupRefused("Set a backup password first.")
    db.execute(select(func.pg_advisory_xact_lock(_LOCK)))
    job = waiting(db)
    if job is not None:
        return job
    return enqueue(db, KIND, {"kind": kind, "user_id": user_id}, max_attempts=1)


def nightly_due(db: Session, now: datetime) -> str | None:
    """The day (UTC) whose nightly file is due and not asked for yet, or None."""
    now = now.astimezone(UTC)
    if now.hour < NIGHTLY_HOUR or not password_set(db):
        return None
    day = now.date().isoformat()
    return None if get_setting(db, NIGHTLY_DAY_KEY) == day else day


def queue_due_nightly(db: Session, now: datetime) -> bool:
    """Queue tonight's backup when it is due (the workers' housekeeping calls this). The day is
    recorded in the same commit as the job, so a restart never makes it twice."""
    day = nightly_due(db, now)
    if day is None:
        return False
    if waiting(db) is not None:
        return False  # one is being made now: tonight's is queued at the next look
    request_backup(db, "nightly")
    set_setting(db, NIGHTLY_DAY_KEY, day, secret=False)
    db.commit()
    return True


def record_result(db: Session, result: dict[str, Any]) -> None:
    """What the last run did: {at, kind, ok, name, size, error}. Never a secret."""
    set_setting(db, RESULT_KEY, json.dumps(result), secret=False)
    if result.get("ok") and result.get("kind") == "nightly":
        set_setting(db, NIGHTLY_OK_KEY, str(result["at"]), secret=False)


def last_result(db: Session) -> dict[str, Any] | None:
    try:
        found = json.loads(get_setting(db, RESULT_KEY) or "null")
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


def with_local(db: Session, facts: dict[str, Any]) -> dict[str, Any]:
    """host-audit's facts with the last good nightly file counted as a backup: when it is newer
    than what backup.sh recorded (or backup.sh never ran), it is the last good backup."""
    part = facts.get("backup")
    stamp = get_setting(db, NIGHTLY_OK_KEY)
    if not stamp or not isinstance(part, dict) or "error" in part:
        return facts
    try:
        ours = datetime.fromisoformat(stamp)
        theirs = datetime.fromisoformat(str(part["last_ok"])) if part.get("last_ok") else None
        if theirs is not None and theirs >= ours:
            return facts
    except (ValueError, TypeError):
        return facts
    return {**facts, "backup": {**part, "last_ok": ours.isoformat(), "local": True}}
