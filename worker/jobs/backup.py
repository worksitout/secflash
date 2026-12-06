"""Makes one backup file (job kind backup, light worker, no heavy tool): runs `pg_dump -Fc` on the
SecFlash database and streams its output, with the .env values a restore needs, into an encrypted
.sfbk file (core.backup_format) under the backup password. The dump never sits in memory or on
disk in plain. The database password reaches pg_dump through its environment, never its command
line. The file is written under a .part name and renamed when it is whole; then the oldest files
over the kept number are deleted and the run is recorded (never the password or a key).

Uses: the pg_dump binary (PostgreSQL client), core.backup_format, core.config,
app.services (backups, events), sqlalchemy (reading the database address).
Used by: worker.main (run_one), tests/test_backup_job.py.
"""

import logging
import os
import shutil
import subprocess  # noqa: S404 (runs pg_dump with fixed arguments)
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.db import utcnow
from app.models import Job
from app.services import backups
from app.services.events import log_event
from core.backup_format import CHUNK, write_backup
from core.config import get_settings
from worker.jobs.base import JobSkipped

log = logging.getLogger("secflash.worker.backup")

KIND = backups.KIND
# Under the 30 minutes after which the main worker takes a running job for dead.
TIMEOUT_SECONDS = 25 * 60


class BackupFailed(RuntimeError):
    """pg_dump didn't finish; the message is its last words, which hold no password."""


def restore_env() -> dict[str, str]:
    """The .env values without which a restored database can't be read: the key that encrypts
    the stored keys and two-factor secrets. Sessions and tokens are plain hashes and need none;
    the other .env secrets only tie this install's containers together."""
    return {"SECFLASH_SECRET_KEY": get_settings().secflash_secret_key}


def dump_env() -> dict[str, str]:
    """pg_dump's environment: where the database is and its password, from DATABASE_URL."""
    url = make_url(get_settings().database_url)
    env = {
        "PATH": os.environ.get("PATH", ""),
        "PGHOST": url.host or "localhost",
        "PGPORT": str(url.port or 5432),
        "PGUSER": url.username or "",
        "PGPASSWORD": url.password or "",
        "PGDATABASE": url.database or "",
        "PGCONNECT_TIMEOUT": "15",
    }
    for name in ("SYSTEMROOT", "LANG"):  # Windows needs the first to open a socket
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def _pieces(out: IO[bytes]) -> Iterator[bytes]:
    while piece := out.read(CHUNK):
        yield piece


def dump_to(path: Path, password: str, meta: dict[str, Any]) -> int:
    """Run pg_dump and write the encrypted file at path. Returns its size. Raises BackupFailed
    when pg_dump isn't there, fails or runs past the time; a half-written file is removed."""
    binary = shutil.which("pg_dump")
    if binary is None:
        raise BackupFailed("pg_dump is not installed in this container.")
    with tempfile.TemporaryFile() as errors:
        proc = subprocess.Popen(  # noqa: S603 (fixed arguments; the password is in env)
            [binary, "--format=custom", "--no-owner", "--no-password"],
            env=dump_env(),
            stdout=subprocess.PIPE,
            stderr=errors,
        )
        timer = threading.Timer(TIMEOUT_SECONDS, proc.kill)
        timer.start()
        try:
            assert proc.stdout is not None
            with path.open("wb") as out:
                size = write_backup(out, password, meta, _pieces(proc.stdout))
            code = proc.wait()
        except BaseException:
            proc.kill()
            proc.wait()
            path.unlink(missing_ok=True)
            raise
        finally:
            timer.cancel()
        if code != 0:
            path.unlink(missing_ok=True)
            errors.seek(0)
            said = errors.read()[-400:].decode("utf-8", errors="replace").strip()
            raise BackupFailed(said or f"pg_dump stopped with code {code}.")
    return size


def run_backup(db: Session, job: Job) -> None:
    kind = job.payload.get("kind")
    if kind not in backups.KINDS:
        raise JobSkipped("not a backup kind")
    password = backups.password(db)
    if not password:
        raise JobSkipped("no backup password is set")
    now = utcnow()
    name = backups.free_name(kind, now)
    part = backups.folder(kind) / (name + backups.PART)
    meta = {"format": 1, "made_at": now.isoformat(), "kind": kind, "env": restore_env()}
    result: dict[str, Any] = {"at": now.isoformat(), "kind": kind, "ok": False, "name": name}
    try:
        size = dump_to(part, password, meta)
        os.chmod(part, 0o644)  # noqa: S103 (encrypted; the api, another user, serves it)
        os.replace(part, part.with_name(name))
    except (BackupFailed, OSError) as exc:
        part.unlink(missing_ok=True)
        result["error"] = str(exc)[:400]
        backups.record_result(db, result)
        log_event(db, "backup_failed", f"Backup failed: {result['error'][:200]}")
        db.commit()
        log.warning("backup failed: %s", result["error"])
        return
    backups.prune(kind)
    result.update(ok=True, size=size, at=utcnow().isoformat())
    backups.record_result(db, result)
    log_event(db, "backup_made", f"Backup made: {name}", data={"kind": kind, "size": size})
    db.commit()
