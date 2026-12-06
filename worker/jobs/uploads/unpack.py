"""Unpacks an uploaded zip so it can be read, and nothing more. The archive is treated as hostile.

Refused outright (nothing is written, or what was written is the caller's to delete):
- a name that leaves the folder: "..", an absolute path, a drive letter, a UNC path;
- more files than core.uploads.MAX_ENTRIES, more unpacked bytes than MAX_TOTAL_BYTES, or an
  unpacked size over MAX_RATIO times the archive (asked above RATIO_FLOOR_BYTES): zip bombs;
- an archive zipfile can't read, or whose content doesn't match its own checksums.
Left out and counted (the rest is still read):
- symbolic links and device, pipe or socket entries (a zip has no hard links to refuse);
- a .git folder (git is never run on uploaded files, and its config could name commands);
- password-protected entries, one file over MAX_FILE_BYTES, a second entry with a name already
  written, a path too long or deep, macOS's __MACOSX copies.
Every entry is written by this code as a plain file, in a folder the caller made for it, from a
stream in small pieces; modes and owners in the archive are ignored, so nothing is executable.
An archive inside the archive is one more file: it is never opened.

Uses: zipfile, core.uploads. Used by: worker.jobs.uploads.session, tests/test_upload_unpack.py.
"""

import re
import stat
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from core import uploads as rules
from core.uploads import UploadRefused

CHUNK = 64 * 1024
_DRIVE = re.compile(r"^[A-Za-z]:")
# Characters no sane repo path has and Windows gives a meaning to (streams, wildcards).
_ODD = re.compile(r'[:*?"<>|\x00-\x1f]')

ESCAPES = "This zip holds a file path that points outside its own folder ({why}). It was not read."
BOMB = (
    "This zip unpacks to far more than its size ({what}), which is how a zip bomb looks. It "
    "was not read."
)
MISMATCH = "This zip's content doesn't match its own checksums. It was not read."


@dataclass
class Unpacked:
    root: Path  # where reading starts: inside the single top folder when the zip has one
    files: int = 0
    bytes: int = 0
    skipped: Counter[str] = field(default_factory=Counter)

    def notes(self) -> dict[str, int]:
        """What was left out, by reason: for the scan's result, counts only."""
        return dict(self.skipped)


def safe_parts(name: str) -> tuple[str, ...] | None:
    """The entry's path as parts under the folder; None for one to leave out. UploadRefused for
    a path that would leave the folder."""
    path = name.replace("\\", "/")
    if path.startswith("/"):
        raise UploadRefused(ESCAPES.format(why="an absolute path"))
    if _DRIVE.match(path):
        raise UploadRefused(ESCAPES.format(why="a drive letter"))
    parts = tuple(p for p in PurePosixPath(path).parts if p not in ("", "."))
    if ".." in parts:
        raise UploadRefused(ESCAPES.format(why='".."'))
    if not parts:
        return None
    if len(path) > rules.MAX_PATH_CHARS or len(parts) > rules.MAX_PATH_DEPTH:
        return None
    if any(_ODD.search(p) or p.endswith((" ", ".")) for p in parts):
        return None
    return parts


def _kind(info: zipfile.ZipInfo) -> str:
    """ "file", "dir", "link" or "special", from the entry's Unix mode when it carries one."""
    mode = info.external_attr >> 16
    kind = stat.S_IFMT(mode)
    if kind == stat.S_IFLNK:
        return "link"
    if kind in (stat.S_IFCHR, stat.S_IFBLK, stat.S_IFIFO, stat.S_IFSOCK):
        return "special"
    if info.is_dir() or kind == stat.S_IFDIR:
        return "dir"
    return "file"


def _plan(
    infos: list[zipfile.ZipInfo], skipped: Counter[str]
) -> list[tuple[zipfile.ZipInfo, tuple[str, ...], bool]]:
    """Which entries get written, and where: (entry, path parts, is a folder). Every name is
    checked before anything is written, so one bad path refuses the whole archive."""
    todo = []
    seen: set[tuple[str, ...]] = set()
    for info in infos:
        parts = safe_parts(info.filename)
        kind = _kind(info)
        if parts is None:
            skipped["odd_path"] += 1
        elif parts[0] == "__MACOSX" or parts[-1] == ".DS_Store":
            continue
        elif ".git" in parts:
            skipped["git_folder"] += 1
        elif kind in ("link", "special"):
            skipped[kind] += 1
        elif kind == "dir":
            todo.append((info, parts, True))
        elif info.flag_bits & 0x1:
            skipped["password_protected"] += 1
        elif info.file_size > rules.MAX_FILE_BYTES:
            skipped["too_big"] += 1
        elif parts in seen:
            skipped["duplicate"] += 1
        else:
            seen.add(parts)
            todo.append((info, parts, False))
    return todo


def _check_size(total: int, archive_bytes: int) -> None:
    if total > rules.MAX_TOTAL_BYTES:
        raise UploadRefused(BOMB.format(what=f"over {rules.MAX_TOTAL_BYTES // rules.MB} MB"))
    if total > rules.RATIO_FLOOR_BYTES and total > archive_bytes * rules.MAX_RATIO:
        raise UploadRefused(BOMB.format(what=f"more than {rules.MAX_RATIO} times"))


def unpack(archive: Path, dest: Path, *, single_top: bool = True) -> Unpacked:
    """Unpack `archive` into `dest`, a fresh folder only the caller knows. UploadRefused, in
    plain words, for an archive that isn't read at all. single_top: start reading inside the
    one folder that wraps everything, when there is one (a repo zip; not a build file)."""
    rules.read_index(archive)  # the index is small enough to load, and it is a zip
    archive_bytes = archive.stat().st_size
    dest.mkdir(parents=True, exist_ok=True)
    out = Unpacked(root=dest)
    base = dest.resolve()
    try:
        with zipfile.ZipFile(archive) as z:
            todo = _plan(z.infolist(), out.skipped)
            # What the index promises, before a byte is written.
            _check_size(sum(i.file_size for i, _, folder in todo if not folder), archive_bytes)
            for info, parts, folder in todo:
                target = base.joinpath(*parts)
                if base not in target.parents:
                    raise UploadRefused(ESCAPES.format(why="an unexpected path"))
                if folder:
                    _mkdir(target, out.skipped)
                elif _mkdir(target.parent, out.skipped):
                    _write(z, info, target, out, archive_bytes)
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError) as exc:
        # RuntimeError: zipfile's own word for an entry it needs a password for.
        raise UploadRefused(MISMATCH) from exc
    out.root = _single_top(base) if single_top else base
    return out


def _mkdir(path: Path, skipped: Counter[str]) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:  # a file already sits where this folder should be
        skipped["odd_path"] += 1
        return False
    return True


def _write(
    z: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path, out: Unpacked, archive_bytes: int
) -> None:
    """Stream one entry to a new plain file, counting what really comes out of it."""
    try:
        sink = target.open("xb")
    except OSError:  # the name is taken (a folder, or a name the file system folds together)
        out.skipped["duplicate"] += 1
        return
    written = 0
    with sink, z.open(info) as source:
        while chunk := source.read(CHUNK):
            written += len(chunk)
            out.bytes += len(chunk)
            if written > rules.MAX_FILE_BYTES:
                raise UploadRefused(BOMB.format(what="one file larger than it says"))
            _check_size(out.bytes, archive_bytes)
            sink.write(chunk)
    out.files += 1


def _single_top(base: Path) -> Path:
    """GitHub's and most tools' zips wrap everything in one folder: read from inside it, so
    paths match the repo's own (and its .secflashignore is found)."""
    inside = list(base.iterdir())
    if len(inside) == 1 and inside[0].is_dir() and not inside[0].is_symlink():
        return inside[0]
    return base
