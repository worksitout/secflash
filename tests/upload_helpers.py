"""Builds zip archives for the upload tests: plain ones, and hostile ones no zip tool would write
(symlink and device entries, paths that leave the folder, a wrong size in the index, a
password flag), by setting the entry's fields by hand or patching the written bytes.

Uses: zipfile, struct. Used by: tests/test_upload_unpack.py, tests/test_uploads.py,
tests/test_build_check.py.
"""

import io
import stat
import struct
import warnings
import zipfile
from pathlib import Path

CENTRAL = b"PK\x01\x02"


def entry(name: str, *, mode: int = 0, flags: int = 0) -> zipfile.ZipInfo:
    """An index entry with the given Unix mode (file type and permissions)."""
    info = zipfile.ZipInfo(name)
    info.create_system = 3  # Unix: external_attr carries the mode
    info.external_attr = mode << 16
    info.flag_bits = flags
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


def zip_bytes(
    files: dict[str, bytes | str] | list[tuple[zipfile.ZipInfo | str, bytes | str]],
) -> bytes:
    """A zip holding `files`: a name-to-content dict, or (entry or name, content) pairs when
    the order, a repeated name or an entry's mode matters."""
    pairs = list(files.items()) if isinstance(files, dict) else files
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z, warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)  # a repeated name is written on purpose
        for name, content in pairs:
            z.writestr(name, content)
    return buf.getvalue()


def write_zip(path: Path, files: dict[str, bytes | str] | list) -> Path:  # type: ignore[type-arg]
    path.write_bytes(zip_bytes(files))
    return path


def symlink(name: str, target: str) -> tuple[zipfile.ZipInfo, str]:
    return entry(name, mode=stat.S_IFLNK | 0o777), target


def device(name: str) -> tuple[zipfile.ZipInfo, bytes]:
    return entry(name, mode=stat.S_IFCHR | 0o666), b""


def patch_index(
    raw: bytes, name: str, *, size: int | None = None, flags: int | None = None
) -> bytes:
    """Change what the index says about one entry: its unpacked size, or its flags (bit 0:
    password-protected). The stored bytes stay as they were."""
    data = bytearray(raw)
    at = data.find(CENTRAL)
    while at >= 0:
        name_len = struct.unpack_from("<H", data, at + 28)[0]
        if bytes(data[at + 46 : at + 46 + name_len]) == name.encode():
            if size is not None:
                struct.pack_into("<I", data, at + 24, size)
            if flags is not None:
                struct.pack_into("<H", data, at + 8, flags)
            return bytes(data)
        at = data.find(CENTRAL, at + 4)
    raise AssertionError(f"{name} not in the index")


def on_disk(folder: Path) -> set[str]:
    """Every file under folder, as forward-slash paths relative to it."""
    return {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
