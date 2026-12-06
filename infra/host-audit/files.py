"""The malware watch's file reads: lists the files in the folders an admin named (POST /files/list)
and hands a batch of them to the worker as one tar stream (POST /files/pack), where YARA-X checks
them. Nothing here runs a program or writes a file; every read is of the host's root at /host,
which is mounted read-only.

Limits: a folder must be an absolute path that leaves out the system folders (DENIED) and runs
through no symbolic link. Inside it, no link is ever followed (os.fwalk without follow_symlinks,
and every file is opened one folder at a time with O_NOFOLLOW), only regular files are read
(devices, pipes and sockets are skipped and counted), folders on another disk are skipped, .ssh
and .gnupg folders are skipped, and a folder stops at max_files files and TIME_CAP seconds. A
file over max_size is counted, never read. Linux only (os.fwalk, dir_fd).
Uses: os, tarfile, json. Used by: control.py (host-audit), tests/test_malware_files.py.
"""

import errno
import io
import json
import os
import stat
import tarfile
import time
from pathlib import Path
from typing import IO, Any

# System folders (AIDE watches those) and what holds secrets: never watched, nor anything under
# them. /usr/share and /usr/local stay open: some web servers keep their files there.
DENIED = (
    "/proc", "/sys", "/dev", "/run", "/boot", "/etc", "/root", "/bin", "/sbin", "/lib", "/lib32",
    "/lib64", "/libx32", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib32", "/usr/lib64",
    "/usr/libexec", "/usr/include", "/snap", "/lost+found", "/var/lib/aide",
    "/var/lib/postgresql", "/var/lib/docker/overlay2", "/var/lib/docker/image",
    "/var/lib/docker/containers", "/var/lib/containerd",
)  # fmt: skip
SKIP_DIRS = frozenset({".ssh", ".gnupg"})
HARD_MAX_FILES = 200_000  # per folder, whatever the caller asks
HARD_MAX_SIZE = 100 * 1024 * 1024  # one file
MAX_FOLDERS = 20
MAX_PACK_FILES = 1000
TIME_CAP = 120.0  # seconds for one folder's listing
MAX_PATH = 4096


class FolderRefused(ValueError):
    """The folder can't be watched; the message says why in plain words."""


def check_folder(path: object) -> str:
    """The folder in its plain form, or FolderRefused. Pure text checks: the same rules as
    core.malware_paths, which the api uses before saving (a test keeps the two in step)."""
    if not isinstance(path, str) or not path.startswith("/"):
        raise FolderRefused("Give the folder's full path, starting with /.")
    if len(path) > 1024 or "\x00" in path or "\\" in path:
        raise FolderRefused("That folder path can't be read.")
    parts = [p for p in path.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise FolderRefused("Give the folder's real path, without ..")
    if not parts:
        raise FolderRefused(
            "The whole disk can't be watched. Name the folder that holds the files."
        )
    clean = "/" + "/".join(parts)
    for denied in DENIED:
        if clean == denied or clean.startswith(denied + "/"):
            raise FolderRefused(f"{denied} is a system folder and can't be watched.")
    return clean


def _is_link(name: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _open_folder(host: Path, folder: str) -> int:
    """A file descriptor of the folder, reached one name at a time from the host's root with
    O_NOFOLLOW, so no link on the way is followed. Raises FolderRefused."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(str(host), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for name in folder.strip("/").split("/"):
            try:
                nxt = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                raise FolderRefused("No such folder on this server.") from None
            except OSError as exc:
                # A link gives ELOOP, or ENOTDIR beside O_DIRECTORY: tell the two apart.
                if exc.errno == errno.ELOOP or _is_link(name, fd):
                    raise FolderRefused(
                        "That path goes through a link. Add the folder the link points to."
                    ) from None
                if exc.errno == errno.ENOTDIR:
                    raise FolderRefused("That path is a file, not a folder.") from None
                raise FolderRefused(f"That folder can't be opened ({exc.strerror}).") from None
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def _rel(top: str, dirpath: str, name: str) -> str:
    base = dirpath[len(top) :].lstrip("/")
    return f"{base}/{name}" if base else name


def list_folder(
    host: Path,
    folder: str,
    *,
    max_files: int,
    max_size: int,
    since_ns: int | None = None,
    entries: bool = False,
) -> dict[str, Any]:
    """What one folder holds: counts, and with entries every file kept as [path, size,
    mtime_ns, ctime_ns]. since_ns counts the files whose ctime (changed by any write, rename
    or chmod, and not settable from user space) is at or after it."""
    out: dict[str, Any] = {"ok": False, "files": 0, "changed": 0, "bytes": 0, "truncated": False}
    skipped = {"too_big": 0, "special": 0, "links": 0, "other_disk": 0, "unreadable": 0}
    out["skipped"] = skipped
    try:
        clean = check_folder(folder)
        root_fd = _open_folder(host, clean)
    except FolderRefused as exc:
        out["error"] = str(exc)
        return out
    max_files = max(1, min(int(max_files), HARD_MAX_FILES))
    max_size = max(1, min(int(max_size), HARD_MAX_SIZE))
    rows: list[list[Any]] = []
    started = time.monotonic()
    try:
        device = os.fstat(root_fd).st_dev
        top = "."
        for dirpath, dirnames, filenames, dir_fd in os.fwalk(top, dir_fd=root_fd):
            keep = []
            for d in sorted(dirnames):
                try:
                    st = os.stat(d, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    skipped["unreadable"] += 1
                    continue
                if stat.S_ISLNK(st.st_mode):
                    skipped["links"] += 1
                elif d in SKIP_DIRS:
                    continue
                elif st.st_dev != device:
                    skipped["other_disk"] += 1
                else:
                    keep.append(d)
            dirnames[:] = keep  # fwalk never follows links; this also leaves out the rest
            for name in sorted(filenames):
                try:
                    st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
                except OSError:
                    skipped["unreadable"] += 1
                    continue
                if stat.S_ISLNK(st.st_mode):
                    skipped["links"] += 1
                    continue
                if not stat.S_ISREG(st.st_mode):
                    skipped["special"] += 1
                    continue
                if st.st_size > max_size:
                    skipped["too_big"] += 1
                    continue
                if out["files"] >= max_files:
                    out["truncated"] = True
                    break
                rel = _rel(top, dirpath, os.fsdecode(name))
                if len(rel) > MAX_PATH:
                    skipped["unreadable"] += 1
                    continue
                out["files"] += 1
                out["bytes"] += st.st_size
                changed = since_ns is not None and st.st_ctime_ns >= since_ns
                out["changed"] += int(changed)
                if entries:
                    rows.append([rel, st.st_size, st.st_mtime_ns, st.st_ctime_ns])
            if out["truncated"] or time.monotonic() - started > TIME_CAP:
                out["truncated"] = True
                break
    finally:
        os.close(root_fd)
    out["ok"] = True
    out["folder"] = clean
    if entries:
        out["entries"] = rows
    return out


def list_folders(host: Path, body: dict[str, Any]) -> dict[str, Any]:
    folders = [f for f in body.get("folders") or [] if isinstance(f, str)][:MAX_FOLDERS]
    since = body.get("since_ns")
    found = {
        f: list_folder(
            host,
            f,
            max_files=int(body.get("max_files") or HARD_MAX_FILES),
            max_size=int(body.get("max_size") or HARD_MAX_SIZE),
            since_ns=int(since) if isinstance(since, int) else None,
            entries=bool(body.get("entries")),
        )
        for f in folders
    }
    return {"now_ns": time.time_ns(), "folders": found}


def _open_file(root_fd: int, rel: str) -> int:
    """The file at rel under the folder, reached one name at a time with O_NOFOLLOW."""
    parts = [p for p in rel.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise OSError("bad path")
    fd = os.dup(root_fd)
    try:
        for name in parts[:-1]:
            nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)


class _View:
    """Reads a buffer as a file without copying it (tarfile asks for blocks)."""

    def __init__(self, view: memoryview) -> None:
        self.view, self.at = view, 0

    def read(self, n: int = -1) -> bytes:
        end = len(self.view) if n < 0 else min(len(self.view), self.at + n)
        out = bytes(self.view[self.at : end])
        self.at = end
        return out


def _read(root_fd: int, rel: str, max_size: int) -> tuple[memoryview | None, dict[str, Any]]:
    """One file's bytes, read into one buffer of its size (so the stream's member length is
    right even if the file grows meanwhile: the extra is left out and the read is refused)."""
    try:
        fd = _open_file(root_fd, rel)
    except OSError:
        return None, {"error": "gone or a link"}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, {"error": "not a regular file"}
        if st.st_size > max_size:
            return None, {"error": "too big"}
        buf = bytearray(st.st_size + 1)
        view, total = memoryview(buf), 0
        with os.fdopen(os.dup(fd), "rb", buffering=0) as f:
            while total < len(buf):
                got = f.readinto(view[total:])
                if not got:
                    break
                total += got
        if total > st.st_size:
            return None, {"error": "changed while read"}
        info = {"size": total, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns}
        return view[:total], info
    except OSError:
        return None, {"error": "unreadable"}
    finally:
        os.close(fd)


def open_pack(host: Path, body: dict[str, Any]) -> tuple[int, list[str], int]:
    """Checks a pack request before anything is sent: (the folder's descriptor, the paths, the
    size cap). Raises FolderRefused. The caller passes the three to write_pack."""
    folder = check_folder(body.get("folder"))
    paths = [p for p in body.get("paths") or [] if isinstance(p, str)][:MAX_PACK_FILES]
    max_size = max(1, min(int(body.get("max_size") or HARD_MAX_SIZE), HARD_MAX_SIZE))
    return _open_folder(host, folder), paths, max_size


def write_pack(root_fd: int, paths: list[str], max_size: int, out: IO[bytes]) -> None:
    """Writes a tar stream to out: member "<n>" holds the n-th asked file's bytes, and the last
    member, "index.json", says for each n its size and times or why it wasn't sent. Member names
    are numbers only, so the reader never uses a host path as a name. Closes root_fd."""
    index: dict[str, Any] = {}
    try:
        with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
            for n, rel in enumerate(paths):
                data, info = _read(root_fd, rel, max_size)
                index[str(n)] = info
                if data is None:
                    continue
                member = tarfile.TarInfo(str(n))
                member.size = len(data)
                member.mtime = int(info["mtime_ns"] // 1_000_000_000)
                tar.addfile(member, _View(data))
                del data  # one file's buffer at a time
            raw = json.dumps(index).encode()
            member = tarfile.TarInfo("index.json")
            member.size = len(raw)
            tar.addfile(member, io.BytesIO(raw))
    finally:
        os.close(root_fd)
