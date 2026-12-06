"""The .sfbk backup file: a small plain header (magic bytes, format version, scrypt salt and
parameters, a nonce prefix, the chunk size), then everything else encrypted with AES-256-GCM in
chunks under a key made from the backup password with scrypt. Each chunk has its own nonce (the
file's prefix, the chunk's number, a last-chunk mark) and is bound to the header, so a changed,
moved, dropped or missing chunk and a cut-off file all fail to open. The encrypted part is a
short JSON record (when it was made and the .env values a restore needs) followed by the
`pg_dump -Fc` output, read and written as a stream so a large dump never sits in memory.

Uses: cryptography (Scrypt, AESGCM). Used by: worker.jobs.backup, core.backup_cli, tests.
"""

import json
import os
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SFBK\r\n\x1a\n"
VERSION = 1
SUFFIX = ".sfbk"
SCRYPT_LOG_N = 15  # n = 2^15: about 32 MB and a fraction of a second per try
SCRYPT_R = 8
SCRYPT_P = 1
MAX_LOG_N = 20  # a header asking for more is refused, not obeyed
CHUNK = 1024 * 1024
MAX_CHUNK = 16 * 1024 * 1024
TAG = 16
MAX_META = 64 * 1024
MIN_PASSWORD = 8

# magic, version, log2(n), r, p, salt, nonce prefix, chunk size
_HEADER = struct.Struct(">8sHBBB16s7sI")
_FRAME = struct.Struct(">BI")  # last-chunk mark, encrypted length
_META_LEN = struct.Struct(">I")


class BackupError(Exception):
    """The file can't be opened; the message says why in plain words, never a secret."""


class NotABackup(BackupError):
    pass


class WrongPassword(BackupError):
    pass


class Damaged(BackupError):
    pass


@dataclass(frozen=True)
class Header:
    log_n: int
    r: int
    p: int
    salt: bytes
    prefix: bytes
    chunk: int

    def pack(self) -> bytes:
        return _HEADER.pack(
            MAGIC, VERSION, self.log_n, self.r, self.p, self.salt, self.prefix, self.chunk
        )


def _key(password: str, header: Header) -> bytes:
    kdf = Scrypt(salt=header.salt, length=32, n=2**header.log_n, r=header.r, p=header.p)
    return kdf.derive(password.encode("utf-8"))


def _nonce(header: Header, number: int, last: bool) -> bytes:
    return header.prefix + number.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def _chunks(parts: Iterable[bytes], size: int) -> Iterator[tuple[bytes, bool]]:
    """parts cut into pieces of exactly size, each with whether it is the last one. The last may
    be shorter or empty; there is always one."""
    held = bytearray()
    for part in parts:
        held += part
        while len(held) > size:
            yield bytes(held[:size]), False
            del held[:size]
    yield bytes(held), True


def write_backup(
    out: BinaryIO,
    password: str,
    meta: dict[str, Any],
    dump: Iterable[bytes],
    *,
    log_n: int = SCRYPT_LOG_N,
    chunk: int = CHUNK,
) -> int:
    """Write one backup file to out. Returns the bytes written."""
    if len(password) < MIN_PASSWORD:
        raise BackupError(f"The backup password is at least {MIN_PASSWORD} characters.")
    record = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    if len(record) > MAX_META:
        raise BackupError("The backup's record is too long.")
    header = Header(log_n, SCRYPT_R, SCRYPT_P, os.urandom(16), os.urandom(7), chunk)
    plain = header.pack()
    aead = AESGCM(_key(password, header))
    out.write(plain)
    written = len(plain)

    def parts() -> Iterator[bytes]:
        yield _META_LEN.pack(len(record)) + record
        yield from dump

    for number, (piece, last) in enumerate(_chunks(parts(), chunk)):
        sealed = aead.encrypt(_nonce(header, number, last), piece, plain)
        out.write(_FRAME.pack(1 if last else 0, len(sealed)))
        out.write(sealed)
        written += _FRAME.size + len(sealed)
    return written


def _read_exact(src: BinaryIO, n: int) -> bytes:
    got = bytearray()
    while len(got) < n:
        more = src.read(n - len(got))
        if not more:
            break
        got += more
    return bytes(got)


def read_header(src: BinaryIO) -> tuple[Header, bytes]:
    plain = _read_exact(src, _HEADER.size)
    if len(plain) < _HEADER.size or not plain.startswith(MAGIC):
        raise NotABackup("This is not a SecFlash backup file.")
    _, version, log_n, r, p, salt, prefix, chunk = _HEADER.unpack(plain)
    if version != VERSION:
        raise NotABackup(f"This backup file is format {version}; this SecFlash reads {VERSION}.")
    if not (SCRYPT_LOG_N <= log_n <= MAX_LOG_N and r == SCRYPT_R and p == SCRYPT_P):
        raise NotABackup("This backup file's header is not one SecFlash writes.")
    if not 0 < chunk <= MAX_CHUNK:
        raise NotABackup("This backup file's header is not one SecFlash writes.")
    return Header(log_n, r, p, salt, prefix, chunk), plain


def _open_chunks(src: BinaryIO, password: str) -> Iterator[bytes]:
    """The decrypted chunks in order. Ends only after a chunk marked last with nothing behind it."""
    header, plain = read_header(src)
    aead = AESGCM(_key(password, header))
    number = 0
    while True:
        frame = _read_exact(src, _FRAME.size)
        if len(frame) < _FRAME.size:
            raise Damaged("The backup file is cut off: its end is missing.")
        mark, length = _FRAME.unpack(frame)
        if mark not in (0, 1) or not TAG <= length <= header.chunk + TAG:
            raise Damaged("The backup file is damaged.")
        sealed = _read_exact(src, length)
        if len(sealed) < length:
            raise Damaged("The backup file is cut off: its end is missing.")
        last = mark == 1
        try:
            piece = aead.decrypt(_nonce(header, number, last), sealed, plain)
        except InvalidTag:
            if number == 0:
                raise WrongPassword("Wrong password, or the backup file is damaged.") from None
            raise Damaged("The backup file is damaged: a part of it was changed.") from None
        yield piece
        if last:
            if src.read(1):
                raise Damaged("The backup file has extra data after its end.")
            return
        number += 1


def open_backup(src: BinaryIO, password: str) -> tuple[dict[str, Any], Iterator[bytes]]:
    """The backup's record and its database dump as a stream of pieces. The record is checked
    before this returns (a wrong password fails here); the dump is checked as it is read, and a
    cut-off or changed file raises before the stream ends, so only a fully read stream counts."""
    pieces = _open_chunks(src, password)
    held = bytearray()
    for piece in pieces:
        held += piece
        if len(held) >= _META_LEN.size:
            break
    if len(held) < _META_LEN.size:
        raise Damaged("The backup file is damaged.")
    (size,) = _META_LEN.unpack_from(held)
    if size > MAX_META:
        raise Damaged("The backup file is damaged.")
    need = _META_LEN.size + size
    while len(held) < need:
        try:
            held += next(pieces)
        except StopIteration:
            raise Damaged("The backup file is damaged.") from None
    try:
        meta = json.loads(bytes(held[_META_LEN.size : need]).decode("utf-8"))
    except ValueError:
        raise Damaged("The backup file is damaged.") from None
    if not isinstance(meta, dict):
        raise Damaged("The backup file is damaged.")
    rest = bytes(held[need:])

    def dump() -> Iterator[bytes]:
        if rest:
            yield rest
        yield from pieces

    return meta, dump()
