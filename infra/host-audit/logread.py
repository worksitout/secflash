"""Reads what was added to one log file since the last look, for host-audit's log watch. The
caller keeps the mark (the file's inode, how far it was read, when it was last seen) and hands it
back, so nothing is written here. A rotated file isn't read twice: the rest of the old file is
read where its new name is, then the new file from its start. A file that got shorter or was
replaced with no rotated copy next to it is reported as cut, and what is left in it isn't read
again. Only whole lines, or whole records of a binary file, are handed out.

Uses: watch (Unreadable), os. Used by: logwatch.py, tests/test_log_read.py.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from watch import Unreadable

MAX_READ = 4_000_000  # per file and look; a file further behind gives only its newest part

Mark = dict[str, Any]


@dataclass(frozen=True)
class New:
    data: bytes
    mark: Mark
    cut: bool = False


def _stat(path: Path) -> os.stat_result | None:
    try:
        return path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise Unreadable(f"{path.name}: {type(exc).__name__}") from exc


def _slice(path: Path, start: int, end: int) -> bytes:
    try:
        with path.open("rb") as fh:
            fh.seek(start)
            return fh.read(max(0, end - start))
    except OSError as exc:
        raise Unreadable(f"{path.name}: {type(exc).__name__}") from exc


def _whole(data: bytes, record: int) -> bytes:
    """Without a last line that isn't finished yet, or half a record."""
    end = len(data) - len(data) % record if record else data.rfind(b"\n") + 1
    return data[:end]


def _rotated(path: Path, mark: Mark) -> tuple[bool, Path | None]:
    """Whether a rotated copy sits next to the file (auth.log.1, auth.log-20261110.gz), and the
    copy itself when it is the very file that was being read, under its new name."""
    found, same = False, None
    try:
        names = sorted(os.listdir(path.parent))
    except OSError as exc:
        raise Unreadable(f"{path.parent.name}: {type(exc).__name__}") from exc
    for name in names:
        if not name.startswith((f"{path.name}.", f"{path.name}-")):
            continue
        st = _stat(path.parent / name)
        if st is None:
            continue
        if st.st_ino == mark["inode"]:
            found, same = True, path.parent / name
        elif max(st.st_mtime, st.st_ctime) >= mark["seen"]:
            found = True  # copied or compressed since the last look
    return found, same


def read_new(path: Path, mark: Mark | None, now: float, record: int = 0) -> New | None:
    """What was added to the file since `mark`: lines, or records of `record` bytes. None when
    the file isn't there. With no mark the newest MAX_READ bytes are read."""
    st = _stat(path)
    if st is None:
        return None
    size, old = st.st_size, b""
    start = mark["offset"] if mark else 0
    if mark and (st.st_ino != mark["inode"] or size < start):
        rotated, copy = _rotated(path, mark)
        if not rotated:
            _slice(path, size, size)  # one that can't even be opened is unreadable, not cut
            return New(b"", {"inode": st.st_ino, "offset": size, "seen": now}, cut=True)
        if copy is not None:
            old = _whole(_slice(copy, start, start + MAX_READ), record)
        start = 0
    if size - start > MAX_READ:
        start = size - MAX_READ
        start -= start % record if record else 0
        data = _slice(path, start, size)
        if not record:  # the read began inside a line
            skip = data.find(b"\n") + 1
            start, data = start + skip, data[skip:]
    else:
        data = _slice(path, start, size)
    data = _whole(data, record)
    return New(old + data, {"inode": st.st_ino, "offset": start + len(data), "seen": now})
