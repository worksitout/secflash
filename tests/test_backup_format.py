"""Tests for the .sfbk backup file: what goes in comes out, the header is plain and everything
after it is not, and a wrong password, a cut-off file, a changed chunk, chunks in another order,
a changed header and extra data at the end all fail to open. Also the restore entry point
(core.backup_cli): the dump on standard output, the saved .env values by name only unless asked.

Uses: core.backup_format, core.backup_cli. Used by: pytest. Needs no database.
"""

import io
import os
import struct
import sys
from typing import Any

import pytest

from core import backup_cli
from core import backup_format as fmt

PASSWORD = "a long backup password"
META: dict[str, Any] = {"format": 1, "env": {"SECFLASH_SECRET_KEY": "the-install-key-value"}}
SMALL = 64  # bytes per chunk in these tests, so a short dump still spans many chunks
HEADER = 40


def _make(dump: bytes, *, chunk: int = SMALL, password: str = PASSWORD) -> bytes:
    out = io.BytesIO()
    size = fmt.write_backup(out, password, META, [dump[:10], dump[10:]], chunk=chunk)
    assert size == len(out.getvalue())
    return out.getvalue()


def _open(data: bytes, password: str = PASSWORD) -> tuple[dict[str, Any], bytes]:
    meta, dump = fmt.open_backup(io.BytesIO(data), password)
    return meta, b"".join(dump)


def _frames(data: bytes) -> list[tuple[int, int]]:
    """(start, end) of each chunk's frame after the header."""
    out, at = [], HEADER
    while at < len(data):
        _, length = struct.unpack_from(">BI", data, at)
        out.append((at, at + 5 + length))
        at += 5 + length
    return out


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 1000, 5000])
def test_what_goes_in_comes_out(size: int) -> None:
    dump = os.urandom(size)
    meta, got = _open(_make(dump))
    assert meta == META
    assert got == dump


def test_the_default_sizes_round_trip() -> None:
    dump = os.urandom(fmt.CHUNK * 2 + 17)
    out = io.BytesIO()
    fmt.write_backup(out, PASSWORD, META, [dump])
    data = out.getvalue()
    assert len(_frames(data)) == 3
    assert _open(data) == (META, dump)


def test_the_header_is_plain_and_nothing_else_is() -> None:
    dump = b"PGDMP plain database rows " * 40
    data = _make(dump)
    assert data.startswith(fmt.MAGIC)
    magic, version, log_n, r, p, salt, prefix, chunk = struct.unpack_from(">8sHBBB16s7sI", data)
    assert (version, log_n, r, p, chunk) == (1, 15, 8, 1, SMALL)
    assert len(salt) == 16 and len(prefix) == 7
    assert b"PGDMP" not in data
    assert b"the-install-key-value" not in data and b"SECFLASH_SECRET_KEY" not in data


def test_two_files_of_the_same_data_differ() -> None:
    assert _make(b"same")[HEADER:] != _make(b"same")[HEADER:]


def test_a_wrong_password_fails_before_any_data() -> None:
    data = _make(os.urandom(500))
    with pytest.raises(fmt.WrongPassword):
        fmt.open_backup(io.BytesIO(data), "another long password")


def test_a_short_password_is_refused() -> None:
    with pytest.raises(fmt.BackupError):
        fmt.write_backup(io.BytesIO(), "short", META, [b"x"])
    with pytest.raises(fmt.BackupError, match="at least 8 characters"):
        fmt.write_backup(io.BytesIO(), "7 chars", META, [b"x"])
    assert fmt.write_backup(io.BytesIO(), "8 chars!", META, [b"x"]) > 0


@pytest.mark.parametrize("keep", ["frame", "half", "no_last"])
def test_a_cut_off_file_fails(keep: str) -> None:
    data = _make(os.urandom(1000))
    frames = _frames(data)
    cut = {
        "frame": frames[-1][0] + 2,  # inside the last chunk's frame
        "half": frames[-1][1] - 5,  # inside the last chunk's data
        "no_last": frames[-1][0],  # every chunk whole, the last one gone
    }[keep]
    with pytest.raises(fmt.Damaged):
        _open(data[:cut])


def test_a_changed_chunk_fails() -> None:
    data = bytearray(_make(os.urandom(1000)))
    start, end = _frames(bytes(data))[3]
    data[(start + end) // 2] ^= 0x01
    meta, dump = fmt.open_backup(io.BytesIO(bytes(data)), PASSWORD)
    assert meta == META  # the record was whole
    with pytest.raises(fmt.Damaged):
        b"".join(dump)


def test_chunks_in_another_order_fail() -> None:
    data = _make(os.urandom(1000))
    frames = _frames(data)
    (a0, a1), (b0, b1) = frames[2], frames[3]
    swapped = data[:a0] + data[b0:b1] + data[a0:a1] + data[b1:]
    with pytest.raises(fmt.Damaged):
        _open(swapped)


def test_a_dropped_chunk_fails() -> None:
    data = _make(os.urandom(1000))
    a0, a1 = _frames(data)[2]
    with pytest.raises(fmt.Damaged):
        _open(data[:a0] + data[a1:])


def test_a_last_mark_moved_forward_fails() -> None:
    data = bytearray(_make(os.urandom(1000)))
    start, end = _frames(bytes(data))[2]
    data[start] = 1  # says "last" early, with the rest cut away
    with pytest.raises(fmt.Damaged):
        _open(bytes(data[:end]))


def test_extra_data_at_the_end_fails() -> None:
    with pytest.raises(fmt.Damaged):
        _open(_make(os.urandom(100)) + b"x")


def test_a_changed_header_fails() -> None:
    data = bytearray(_make(os.urandom(100)))
    data[20] ^= 0x01  # the salt: another key
    with pytest.raises(fmt.WrongPassword):
        _open(bytes(data))
    data = bytearray(_make(os.urandom(100)))
    data[39] ^= 0x01  # the chunk size: read as written, but the header no longer matches
    with pytest.raises(fmt.BackupError):
        _open(bytes(data))


def test_a_header_asking_for_too_much_work_is_refused() -> None:
    data = bytearray(_make(b"x"))
    data[10] = 30  # log2(n)
    with pytest.raises(fmt.NotABackup):
        _open(bytes(data))


def test_another_file_is_not_a_backup() -> None:
    with pytest.raises(fmt.NotABackup):
        _open(b"PGDMP" + os.urandom(200))
    with pytest.raises(fmt.NotABackup):
        _open(b"")


class _In:
    def __init__(self, data: bytes) -> None:
        self.buffer = io.BytesIO(data)


class _Out(io.StringIO):
    """Standard output with both sides: text for print, .buffer for the dump's bytes."""

    def __init__(self) -> None:
        super().__init__()
        self.buffer = io.BytesIO()


def _cli(monkeypatch: pytest.MonkeyPatch, args: list[str], stdin: bytes) -> tuple[int, _Out]:
    out = _Out()
    monkeypatch.setattr(sys, "stdin", _In(stdin))
    monkeypatch.setattr(sys, "stdout", out)
    return backup_cli.main(args), out


def test_the_restore_entry_point_writes_the_dump(monkeypatch: pytest.MonkeyPatch) -> None:
    dump = os.urandom(700)
    code, out = _cli(monkeypatch, ["dump"], PASSWORD.encode() + b"\n" + _make(dump))
    assert code == 0
    assert out.buffer.getvalue() == dump


def test_the_restore_entry_point_fails_cleanly_on_a_wrong_password(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stdin = b"not the password at all\n" + _make(os.urandom(700))
    code, out = _cli(monkeypatch, ["dump"], stdin)
    assert code == 2
    assert out.buffer.getvalue() == b""
    err = capsys.readouterr().err
    assert "Wrong password" in err
    assert "not the password" not in err


def test_the_restore_entry_point_stops_at_a_damaged_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = _make(os.urandom(700))
    code, _ = _cli(monkeypatch, ["dump"], PASSWORD.encode() + b"\n" + data[:-30])
    assert code == 2
    assert "cut off" in capsys.readouterr().err


def test_the_restore_entry_point_names_keys_and_shows_values_only_when_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    stdin = PASSWORD.encode() + b"\n" + _make(os.urandom(300))
    monkeypatch.setenv("SECFLASH_SECRET_KEY", "the-install-key-value")
    code, out = _cli(monkeypatch, ["keys"], stdin)
    assert code == 0
    assert out.getvalue() == "SECFLASH_SECRET_KEY: same as this install\n"

    monkeypatch.setenv("SECFLASH_SECRET_KEY", "a-fresh-install-key")
    code, out = _cli(monkeypatch, ["keys"], stdin)
    assert code == 0
    assert "DIFFERENT" in out.getvalue()
    assert "the-install-key-value" not in out.getvalue()

    code, out = _cli(monkeypatch, ["keys", "--show"], stdin)
    assert code == 0
    assert "SECFLASH_SECRET_KEY=the-install-key-value\n" in out.getvalue()
