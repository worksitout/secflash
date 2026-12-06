"""Who signed an Android build: the certificates from the old JAR signature (META-INF/*.RSA,
.DSA, .EC) and from the APK Signing Block that newer builds carry in front of the zip index
(signature schemes v2 and v3). Only the certificate's subject is looked at: a build signed with
Android's shared debug certificate ("CN=Android Debug") is a debug build, and its key is public.
No signature is verified here; that is the phone's and the store's job.

The signing block is read from the stored file with seeks: 8 bytes of size and a 16-byte magic
right before the zip index, then length-prefixed pairs. Every length is checked against what is
left, so a made-up size can't make this read more than the block's cap.

Uses: cryptography (x509, pkcs7), struct, core.uploads (index position). Used by:
worker.jobs.build.apk.
"""

import struct
from pathlib import Path
from typing import BinaryIO

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7

MAGIC = b"APK Sig Block 42"
V2, V3, V31 = 0x7109871A, 0xF05368C0, 0x1B93AD61
MAX_BLOCK = 8 * 1024 * 1024
MAX_CERTS = 20
DEBUG_NAMES = ("CN=Android Debug",)
_EOCD = b"PK\x05\x06"


def _subject(der: bytes) -> str | None:
    try:
        return x509.load_der_x509_certificate(der).subject.rfc4514_string()
    except Exception:  # noqa: BLE001 (not a certificate we can read)
        return None


def from_meta_inf(files: list[Path]) -> list[str]:
    """Subjects of the certificates in the JAR signature files."""
    out: list[str] = []
    for path in files[:MAX_CERTS]:
        try:
            if path.stat().st_size > MAX_BLOCK:
                continue
            certs = pkcs7.load_der_pkcs7_certificates(path.read_bytes())
        except Exception:  # noqa: BLE001, S112 (unreadable signature file: nothing to say)
            continue
        out += [c.subject.rfc4514_string() for c in certs[:MAX_CERTS]]
    return out


def _index_offset(f: BinaryIO, size: int) -> int | None:
    tail_len = min(size, 22 + 0xFFFF)
    f.seek(size - tail_len)
    tail = f.read(tail_len)
    at = tail.rfind(_EOCD)
    if at < 0 or len(tail) - at < 22:
        return None
    return int(struct.unpack_from("<I", tail, at + 16)[0])


def _chunks(data: bytes, width: int = 4) -> list[bytes]:
    """A sequence of length-prefixed pieces. Stops at the first length that doesn't fit."""
    out: list[bytes] = []
    at = 0
    fmt = "<I" if width == 4 else "<Q"
    while at + width <= len(data) and len(out) < 1000:
        (n,) = struct.unpack_from(fmt, data, at)
        at += width
        if n > len(data) - at:
            break
        out.append(data[at : at + n])
        at += n
    return out


def from_signing_block(apk: Path) -> list[str]:
    """Subjects of the certificates in the APK Signing Block; empty when there is none."""
    size = apk.stat().st_size
    with apk.open("rb") as f:
        index_at = _index_offset(f, size)
        if index_at is None or index_at < 32:
            return []
        f.seek(index_at - 24)
        footer = f.read(24)
        if footer[8:] != MAGIC:
            return []
        (block_size,) = struct.unpack_from("<Q", footer, 0)
        if block_size < 24 or block_size > MAX_BLOCK or block_size + 8 > index_at:
            return []
        f.seek(index_at - block_size)
        pairs = f.read(block_size - 24)
    out: list[str] = []
    for pair in _chunks(pairs, width=8):
        if len(pair) < 4 or struct.unpack_from("<I", pair, 0)[0] not in (V2, V3, V31):
            continue
        signers = _chunks(pair[4:])
        for signer in _chunks(signers[0]) if signers else []:
            parts = _chunks(signer)  # signed data, [min/max SDK in v3], signatures, public key
            signed = _chunks(parts[0]) if parts else []  # digests, certificates, attributes
            for der in _chunks(signed[1]) if len(signed) > 1 else []:
                subject = _subject(der)
                if subject and len(out) < MAX_CERTS:
                    out.append(subject)
    return out


def is_debug(subjects: list[str]) -> bool:
    return any(name in s for s in subjects for name in DEBUG_NAMES)
